//! Collector for DOM-027..030 / PRIV-013 facts ([`MiscInfo`]): a few cheap
//! reads of the domain head, FRS container, schema and DisplaySpecifiers.

use super::base_entry;
use crate::model::time::parse_generalized_time;
use super::sysvol::unc_hosts;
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
    let dfsr_migration_flags = part(warnings, "DFSR-GlobalSettings", dfsr_migration_flags(dir, domain_dn)).flatten();
    let java_schema = part(warnings, "Java-Schema", java_schema(dir, &root.schema_nc));
    let display_specifier_menus = part(warnings, "DisplaySpecifiers", display_menus(dir, &root.config_nc));
    let container_classes = part(warnings, "Schema-Klassen", container_classes(dir, &root.schema_nc));
    let dmsa_class_guid = part(warnings, "dMSA-Schemaklasse", dmsa_class_guid(dir, &root.schema_nc));
    let subnets = part(warnings, "Subnetze", subnets(dir, &root.config_nc));
    let joined_computers = part(warnings, "mS-DS-CreatorSID", joined_computers(dir, domain_dn));
    let logon_script_servers = part(warnings, "scriptPath", logon_script_servers(dir, domain_dn));
    let faked_pwd_changes = part(warnings, "Replikationsmetadaten", faked_pwd_changes(dir, domain_dn));
    let deny_unauthenticated_bind = part(warnings, "msDS-Other-Settings", deny_unauthenticated_bind(dir, &root.config_nc));
    let ou_links = part(warnings, "gPLink der OUs", ou_links(dir, domain_dn));
    let site_sds = part(warnings, "Standorte", site_sds(dir, &root.config_nc));
    let synced_sids = part(warnings, "ms-DS-ConsistencyGuid", synced_sids(dir, domain_dn));
    let laps_guids = part(warnings, "LAPS-Schemaattribute", laps_guids(dir, &root.schema_nc));
    MiscInfo {
        ou_links,
        site_sds,
        synced_sids,
        laps_guids,
        dc_hosts: None, // read from the DCs themselves, filled by the live collection
        sysvol_acls: None,
        deny_unauthenticated_bind,
        logon_script_servers,
        faked_pwd_changes,
        joined_computers,
        smartcard_pwd_rotation,
        sysvol_uses_frs,
        dfsr_migration_flags,
        java_schema,
        display_specifier_menus,
        container_classes,
        dmsa_class_guid,
        subnets,
        dc_addresses: None, // needs DNS, filled by the live collection
    }
}

fn ou_links<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<Vec<String>> {
    let req = SearchRequest::new(domain_dn, Scope::Subtree, "(&(objectClass=organizationalUnit)(gPLink=*))", &["gPLink"]);
    let mut links = Vec::new();
    for e in search_or_empty(dir, &req)? {
        // The DC OU does not count: its links never reach workstations or member servers.
        if !e.dn.to_ascii_lowercase().starts_with("ou=domain controllers,")
            && let Some(v) = e.first_str("gPLink")?
        {
            links.extend(super::parse::gp_link_guids(v));
        }
    }
    links.sort_unstable();
    links.dedup();
    Ok(links)
}

fn site_sds<D: Directory + ?Sized>(dir: &mut D, config_nc: &str) -> Result<Vec<(String, Bytes)>> {
    let base = format!("CN=Sites,{config_nc}");
    let req = SearchRequest::new(&base, Scope::OneLevel, "(objectClass=site)", &[super::ATTR_SD])
        .with_sd_flags(super::sd_flags::OWNER_AND_DACL);
    Ok(search_or_empty(dir, &req)?
        .iter()
        .filter_map(|e| Some((e.dn.clone(), Bytes(e.first_bytes(super::ATTR_SD)?.to_vec()))))
        .collect())
}

fn synced_sids<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<Vec<Sid>> {
    let filter = "(&(objectCategory=person)(objectClass=user)(mS-DS-ConsistencyGuid=*))";
    let req = SearchRequest::new(domain_dn, Scope::Subtree, filter, &["objectSid"]);
    Ok(search_or_empty(dir, &req)?
        .iter()
        .filter_map(|e| Sid::from_bytes(e.first_bytes("objectSid")?).ok())
        .collect())
}

fn laps_guids<D: Directory + ?Sized>(dir: &mut D, schema_nc: &str) -> Result<Vec<Bytes>> {
    let filter = "(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password))";
    let req = SearchRequest::new(schema_nc, Scope::OneLevel, filter, &["schemaIDGUID"]);
    Ok(search_or_empty(dir, &req)?
        .iter()
        .filter_map(|e| e.first_bytes("schemaIDGUID").map(|b| Bytes(b.to_vec())))
        .collect())
}

fn smartcard_rotation<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<bool> {
    let attr = "msDS-ExpirePasswordsOnSmartCardOnlyAccounts";
    Ok(match base_entry(dir, domain_dn, &[attr])? {
        Some(e) => e.first_bool(attr)?.unwrap_or(false),
        None => false,
    })
}

fn dfsr_migration_flags<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<Option<i64>> {
    let dn = format!("CN=DFSR-GlobalSettings,CN=System,{domain_dn}");
    match base_entry(dir, &dn, &["msDFSR-Flags"])? {
        Some(e) => e.first_i64("msDFSR-Flags"),
        None => Ok(None),
    }
}

fn deny_unauthenticated_bind<D: Directory + ?Sized>(dir: &mut D, config_nc: &str) -> Result<bool> {
    let dn = format!("CN=Directory Service,CN=Windows NT,CN=Services,{config_nc}");
    Ok(match base_entry(dir, &dn, &["msDS-Other-Settings"])? {
        Some(e) => e.strs("msDS-Other-Settings")?.iter().any(|s| s.trim().eq_ignore_ascii_case("DenyUnauthenticatedBind=1")),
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

fn logon_script_servers<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<Vec<(String, String)>> {
    // \5c = backslash: scriptPath starting with \\
    let req = SearchRequest::new(domain_dn, Scope::Subtree, r"(scriptPath=\5c\5c*)", &["scriptPath"]);
    let mut out = Vec::new();
    for e in dir.search(&req)? {
        if let Some(host) = e.first_str("scriptPath")?.and_then(|p| unc_hosts(p).into_iter().next()) {
            out.push((e.dn.clone(), host));
        }
    }
    Ok(out)
}

// shortcut: reads the metadata of every enabled user; restrict to admins if this gets too slow.
fn faked_pwd_changes<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str) -> Result<Vec<String>> {
    let filter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";
    let req = SearchRequest::new(domain_dn, Scope::Subtree, filter, &["msDS-ReplAttributeMetaData"]);
    let mut out = Vec::new();
    for e in dir.search(&req)? {
        let meta = e.strs("msDS-ReplAttributeMetaData")?;
        let changed = |attr: &str| meta.iter().find_map(|x| originating_change(x, attr));
        // A day of slack: both are written by the same password change.
        if let (Some(set), Some(hash)) = (changed("pwdLastSet"), changed("unicodePwd"))
            && set - hash > 86_400
        {
            out.push(e.dn.clone());
        }
    }
    Ok(out)
}

/// ftimeLastOriginatingChange of `attr` from one DS_REPL_ATTR_META_DATA XML value.
fn originating_change(xml: &str, attr: &str) -> Option<i64> {
    let tag = |name: &str| xml.split_once(&format!("<{name}>"))?.1.split_once(&format!("</{name}>")).map(|p| p.0);
    if tag("pszAttributeName")? != attr {
        return None;
    }
    // "2024-01-31T12:00:00Z" -> generalized time
    let digits: String = tag("ftimeLastOriginatingChange")?.chars().filter(char::is_ascii_digit).collect();
    parse_generalized_time(&format!("{digits}.0Z"))
}

/// shortcut: all locales are read (CN=409 alone would miss other languages); upgrade to a
/// 409-only query if the container turns out to be large.
fn display_menus<D: Directory + ?Sized>(dir: &mut D, config_nc: &str) -> Result<Vec<DisplayMenu>> {
    let base = format!("CN=DisplaySpecifiers,{config_nc}");
    let req = SearchRequest::new(&base, Scope::Subtree, "(adminContextMenu=*)", &["adminContextMenu"]);
    let mut out = Vec::new();
    for e in search_or_empty(dir, &req)? {
        for v in e.strs("adminContextMenu")? {
            if v.contains("\\\\") || v.contains("//") {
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

    #[test]
    fn dfsr_flags() {
        let mut d = One(vec![RawEntry::new("CN=DFSR-GlobalSettings").with("msDFSR-Flags", &["48"])]);
        assert_eq!(dfsr_migration_flags(&mut d, "DC=x").unwrap(), Some(48));
        assert_eq!(dfsr_migration_flags(&mut One(vec![]), "DC=x").unwrap(), None);
    }

    #[test]
    fn repl_metadata_times() {
        let meta = |a: &str, t: &str| format!("<DS_REPL_ATTR_META_DATA><pszAttributeName>{a}</pszAttributeName><ftimeLastOriginatingChange>{t}</ftimeLastOriginatingChange></DS_REPL_ATTR_META_DATA>");
        let set = meta("pwdLastSet", "2024-03-01T00:00:00Z");
        let hash = meta("unicodePwd", "2020-01-01T00:00:00Z");
        let mut d = One(vec![RawEntry::new("CN=a").with("msDS-ReplAttributeMetaData", &[&set, &hash])]);
        assert_eq!(faked_pwd_changes(&mut d, "DC=x").unwrap(), vec!["CN=a"]);
        assert_eq!(unc_hosts(r"0CmdLine=\\Evil.other.tld\share\a.bat"), vec!["evil.other.tld"]);
    }
}
