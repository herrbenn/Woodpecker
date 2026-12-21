//! Collector for DOM-027..030 / PRIV-013 facts ([`MiscInfo`]): a few cheap
//! reads of the domain head, FRS container, schema and DisplaySpecifiers.

use super::base_entry;
use crate::error::{AdqError, Result};
use crate::ldap::rootdse::RootDse;
use crate::ldap::{Directory, Scope, SearchRequest};
use crate::model::{Bytes, Sid};
use crate::model::misc::{DisplayMenu, MiscInfo};

/// Each part fails on its own: a problem becomes a warning and the field stays `None`.
pub(super) fn collect_misc<D: Directory + ?Sized>(dir: &mut D, root: &RootDse, warnings: &mut Vec<String>) -> MiscInfo {
    fn part<T>(warnings: &mut Vec<String>, what: &str, r: Result<T>) -> Option<T> {
        r.map_err(|e| warnings.push(format!("{what} nicht lesbar: {e}"))).ok()
    }
    let domain_dn = root.default_nc.as_str();
    let smartcard_pwd_rotation = part(warnings, "msDS-ExpirePasswordsOnSmartCardOnlyAccounts", smartcard_rotation(dir, domain_dn));
    let frs_dn = format!("CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,{domain_dn}");
    let sysvol_uses_frs = part(warnings, "FRS-Container", base_entry(dir, &frs_dn, &["cn"]).map(|e| e.is_some()));
    let java_schema = part(warnings, "Java-Schema", java_schema(dir, &root.schema_nc));
    let display_specifier_menus = part(warnings, "DisplaySpecifiers", display_menus(dir, &root.config_nc));
    let container_classes = part(warnings, "Schema-Klassen", container_classes(dir, &root.schema_nc));
    let dmsa_class_guid = part(warnings, "dMSA-Schemaklasse", dmsa_class_guid(dir, &root.schema_nc));
    let subnets = part(warnings, "Subnetze", subnets(dir, &root.config_nc));
    let joined_computers = part(warnings, "mS-DS-CreatorSID", joined_computers(dir, domain_dn));
    MiscInfo {
        joined_computers,
        smartcard_pwd_rotation,
        sysvol_uses_frs,
        java_schema,
        display_specifier_menus,
        container_classes,
        dmsa_class_guid,
        subnets,
        dc_addresses: None, // needs DNS, filled by the live collection
    }
}

fn smartcard_rotation<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<bool> {
    let attr = "msDS-ExpirePasswordsOnSmartCardOnlyAccounts";
    Ok(match base_entry(dir, domain_dn, &[attr])? {
        Some(e) => e.first_bool(attr)?.unwrap_or(false),
        None => false,
    })
}

/// A missing container is an empty result, not an error.
fn search_or_empty<D: Directory + ?Sized>(dir: &mut D, req: &SearchRequest) -> Result<Vec<crate::ldap::RawEntry>> {
    match dir.search(req) {
        Err(AdqError::NoSuchObject(_)) => Ok(Vec::new()),
        r => r,
    }
}

/// RFC 2713 attributes/classes (javaClassName, javaSerializedData, javaContainer, …).
fn java_schema<D: Directory + ?Sized>(dir: &mut D, schema_nc: &str) -> Result<Vec<String>> {
    let req = SearchRequest::new(schema_nc, Scope::OneLevel, "(lDAPDisplayName=java*)", &["lDAPDisplayName"]);
    let mut names = Vec::new();
    for e in search_or_empty(dir, &req)? {
        if let Some(n) = e.first_str("lDAPDisplayName")? {
            names.push(n.to_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
}

// shortcut: only direct subclasses of `container` with their own possSuperiors, follow the
// class chain if an indirect one ever matters.
fn container_classes<D: Directory + ?Sized>(dir: &mut D, schema_nc: &str) -> Result<Vec<String>> {
    let filter = "(&(objectClass=classSchema)(subClassOf=container)(|(possSuperiors=computer)(possSuperiors=user)))";
    let req = SearchRequest::new(schema_nc, Scope::OneLevel, filter, &["lDAPDisplayName"]);
    let mut names = Vec::new();
    for e in search_or_empty(dir, &req)? {
        if let Some(n) = e.first_str("lDAPDisplayName")? {
            names.push(n.to_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
}

fn dmsa_class_guid<D: Directory + ?Sized>(dir: &mut D, schema_nc: &str) -> Result<Bytes> {
    let filter = "(lDAPDisplayName=msDS-DelegatedManagedServiceAccount)";
    let req = SearchRequest::new(schema_nc, Scope::OneLevel, filter, &["schemaIDGUID"]);
    let found = search_or_empty(dir, &req)?;
    Ok(Bytes(found.first().and_then(|e| e.first_bytes("schemaIDGUID")).map(<[u8]>::to_vec).unwrap_or_default()))
}

fn subnets<D: Directory + ?Sized>(dir: &mut D, config_nc: &str) -> Result<Vec<String>> {
    let base = format!("CN=Subnets,CN=Sites,{config_nc}");
    let req = SearchRequest::new(&base, Scope::OneLevel, "(objectClass=subnet)", &["name"]);
    let mut names = Vec::new();
    for e in search_or_empty(dir, &req)? {
        if let Some(n) = e.first_str("name")? {
            names.push(n.to_owned());
        }
    }
    Ok(names)
}

fn joined_computers<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<Vec<(String, Sid)>> {
    let filter = "(&(objectCategory=computer)(mS-DS-CreatorSID=*))";
    let req = SearchRequest::new(domain_dn, Scope::Subtree, filter, &["mS-DS-CreatorSID"]);
    let mut out = Vec::new();
    for e in dir.search(&req)? {
        if let Some(sid) = e.first_bytes("mS-DS-CreatorSID").and_then(|b| Sid::from_bytes(b).ok()) {
            out.push((e.dn.clone(), sid));
        }
    }
    Ok(out)
}

/// shortcut: all locales are read (CN=409 alone would miss other languages); upgrade to a
/// 409-only query if the container turns out to be large.
fn display_menus<D: Directory + ?Sized>(dir: &mut D, config_nc: &str) -> Result<Vec<DisplayMenu>> {
    let base = format!("CN=DisplaySpecifiers,{config_nc}");
    let req = SearchRequest::new(&base, Scope::Subtree, "(adminContextMenu=*)", &["adminContextMenu"]);
    let mut out = Vec::new();
    for e in search_or_empty(dir, &req)? {
        for v in e.strs("adminContextMenu")? {
            if v.contains("\\\\") {
                out.push(DisplayMenu { dn: e.dn.clone(), value: v });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldap::RawEntry;

    struct One(Vec<RawEntry>);
    impl Directory for One {
        fn search(&mut self, _: &SearchRequest) -> Result<Vec<RawEntry>> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn java_names_sorted() {
        let mut d = One(vec![
            RawEntry::new("CN=b").with("lDAPDisplayName", &["javaSerializedData"]),
            RawEntry::new("CN=a").with("lDAPDisplayName", &["javaClassName"]),
        ]);
        assert_eq!(java_schema(&mut d, "CN=Schema").unwrap(), vec!["javaClassName", "javaSerializedData"]);
    }

    #[test]
    fn only_unc_menus_kept() {
        let mut d = One(vec![RawEntry::new("CN=user-Display,CN=409,CN=DisplaySpecifiers")
            .with("adminContextMenu", &["2,Tool,\\\\evil\\share\\a.exe", "3,Local,notepad.exe"])]);
        let m = display_menus(&mut d, "CN=Configuration").unwrap();
        assert_eq!(m.len(), 1);
        assert!(m[0].value.contains("evil"));
    }

    #[test]
    fn smartcard_attr() {
        let mut d = One(vec![RawEntry::new("DC=x").with("msDS-ExpirePasswordsOnSmartCardOnlyAccounts", &["TRUE"])]);
        assert!(smartcard_rotation(&mut d, "DC=x").unwrap());
        let mut d = One(vec![RawEntry::new("DC=x")]);
        assert!(!smartcard_rotation(&mut d, "DC=x").unwrap());
    }
}
