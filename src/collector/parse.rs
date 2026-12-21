//! RawEntry → model. Pure functions, fully unit-tested with fixtures.

use crate::error::{AdqError, Result};
use crate::ldap::RawEntry;
use crate::model::flags::{pwd_properties, sam_account_type};
use crate::model::pki::{CertAuthority, CertTemplate, OidGroupLink};
use crate::model::time::{filetime_to_unix, parse_generalized_time};
use crate::model::{
    Account, AccountKind, AdInterval, Bytes, FineGrainedPolicy, ForeignPrincipal, Gpo, Group,
    PasswordPolicy, ReplMeta, Rodc, Sid, Trust,
};

pub const ACCOUNT_FILTER: &str =
    "(|(sAMAccountType=805306368)(sAMAccountType=805306369)(sAMAccountType=805306370))";

const ACCOUNT_ATTRS_BASE: &[&str] = &[
    "sAMAccountName",
    "objectSid",
    "objectClass",
    "sAMAccountType",
    "userAccountControl",
    "primaryGroupID",
    "adminCount",
    "pwdLastSet",
    "lastLogonTimestamp",
    "whenCreated",
    "servicePrincipalName",
    "msDS-SupportedEncryptionTypes",
    "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "msDS-GroupMSAMembership",
    "sIDHistory",
    "operatingSystem",
    "operatingSystemVersion",
    "dNSHostName",
    "mail",
    "userPrincipalName",
    "displayName",
    "description",
    "userPassword",
    "unixUserPassword",
    "msSFU30Password",
];
/// Only their presence is recorded; the values are never stored or printed.
const PASSWORD_ATTRS: &[&str] = &["userPassword", "unixUserPassword", "msSFU30Password"];
pub const ATTR_LEGACY_LAPS: &str = "ms-Mcs-AdmPwdExpirationTime";
pub const ATTR_WINDOWS_LAPS: &str = "msLAPS-PasswordExpirationTime";

/// LAPS attributes are only requested if the schema has them.
pub fn account_attrs(legacy_laps: bool, windows_laps: bool) -> Vec<&'static str> {
    let mut v = ACCOUNT_ATTRS_BASE.to_vec();
    if legacy_laps {
        v.push(ATTR_LEGACY_LAPS);
    }
    if windows_laps {
        v.push(ATTR_WINDOWS_LAPS);
    }
    v
}

pub const GROUP_ATTRS: &[&str] = &["sAMAccountName", "objectSid", "groupType", "adminCount", "member", "whenCreated"];

pub const DOMAIN_ATTRS: &[&str] = &[
    "objectSid",
    "ms-DS-MachineAccountQuota",
    "minPwdLength",
    "pwdHistoryLength",
    "maxPwdAge",
    "minPwdAge",
    "lockoutThreshold",
    "lockoutDuration",
    "lockOutObservationWindow",
    "pwdProperties",
    "wellKnownObjects",
];

pub const WK_COMPUTERS: &str = "AA312825768811D1ADED00C04FD8D5CD";
pub const WK_USERS: &str = "A9D1CA15768811D1ADED00C04FD8D5CD";

/// DN for `guid` from wellKnownObjects values ("B:32:<GUID>:<DN>").
pub fn well_known_dn(values: &[String], guid: &str) -> Option<String> {
    values.iter().find_map(|v| {
        let mut p = v.splitn(4, ':');
        let (kind, _len, g, dn) = (p.next()?, p.next()?, p.next()?, p.next()?);
        (kind == "B" && g.eq_ignore_ascii_case(guid)).then(|| dn.to_owned())
    })
}

pub const TRUST_ATTRS: &[&str] = &[
    "trustPartner",
    "flatName",
    "trustDirection",
    "trustType",
    "trustAttributes",
    "securityIdentifier",
    "whenCreated",
    "whenChanged",
    "msDS-SupportedEncryptionTypes",
];

pub const PSO_ATTRS: &[&str] = &[
    "cn",
    "msDS-PasswordSettingsPrecedence",
    "msDS-MinimumPasswordLength",
    "msDS-PasswordHistoryLength",
    "msDS-PasswordComplexityEnabled",
    "msDS-PasswordReversibleEncryptionEnabled",
    "msDS-MaximumPasswordAge",
    "msDS-MinimumPasswordAge",
    "msDS-LockoutThreshold",
    "msDS-LockoutDuration",
    "msDS-LockoutObservationWindow",
    "msDS-PSOAppliesTo",
];

fn req_str(e: &RawEntry, attr: &str) -> Result<String> {
    e.first_str(attr)?
        .map(str::to_owned)
        .ok_or_else(|| AdqError::missing(&e.dn, attr))
}

fn opt_str(e: &RawEntry, attr: &str) -> Result<Option<String>> {
    Ok(e.first_str(attr)?.map(str::to_owned))
}

fn sid_from(e: &RawEntry, attr: &str, bytes: &[u8]) -> Result<Sid> {
    Sid::from_bytes(bytes).map_err(|err| AdqError::invalid(&e.dn, attr, err.to_string()))
}

fn req_sid(e: &RawEntry, attr: &str) -> Result<Sid> {
    let b = e.first_bytes(attr).ok_or_else(|| AdqError::missing(&e.dn, attr))?;
    sid_from(e, attr, b)
}

fn filetime(e: &RawEntry, attr: &str) -> Result<Option<i64>> {
    Ok(e.first_i64(attr)?.and_then(filetime_to_unix))
}

fn generalized(e: &RawEntry, attr: &str) -> Result<Option<i64>> {
    Ok(e.first_str(attr)?.and_then(parse_generalized_time))
}

fn interval(e: &RawEntry, attr: &str) -> Result<Option<AdInterval>> {
    Ok(e.first_i64(attr)?.map(AdInterval::from_raw))
}

fn account_kind(e: &RawEntry) -> Result<AccountKind> {
    let classes: Vec<String> = e
        .strs("objectClass")?
        .into_iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let has = |c: &str| classes.iter().any(|x| x == c);
    // Order matters: managed service accounts are also of class computer.
    Ok(if has("msds-delegatedmanagedserviceaccount") {
        AccountKind::DelegatedManagedServiceAccount
    } else if has("msds-groupmanagedserviceaccount") {
        AccountKind::GroupManagedServiceAccount
    } else if has("msds-managedserviceaccount") {
        AccountKind::ManagedServiceAccount
    } else if e.first_u32("sAMAccountType")? == Some(sam_account_type::TRUST_ACCOUNT) {
        AccountKind::Trust
    } else if has("computer") {
        AccountKind::Computer
    } else {
        AccountKind::User
    })
}

pub fn parse_account(e: &RawEntry) -> Result<Account> {
    let sid_history = e
        .values("sIDHistory")
        .iter()
        .map(|b| sid_from(e, "sIDHistory", b))
        .collect::<Result<Vec<_>>>()?;
    Ok(Account {
        kind: account_kind(e)?,
        sam: req_str(e, "sAMAccountName")?,
        dn: e.dn.clone(),
        sid: req_sid(e, "objectSid")?,
        upn: opt_str(e, "userPrincipalName")?,
        display_name: opt_str(e, "displayName")?,
        uac: e
            .first_u32_bits("userAccountControl")?
            .ok_or_else(|| AdqError::missing(&e.dn, "userAccountControl"))?,
        primary_group_rid: e.first_u32("primaryGroupID")?,
        admin_count: e.first_i64("adminCount")? == Some(1),
        pwd_last_set: filetime(e, "pwdLastSet")?,
        last_logon_timestamp: filetime(e, "lastLogonTimestamp")?,
        when_created: generalized(e, "whenCreated")?,
        spns: e.strs("servicePrincipalName")?,
        supported_enc_types: e.first_u32_bits("msDS-SupportedEncryptionTypes")?,
        allowed_to_delegate_to: e.strs("msDS-AllowedToDelegateTo")?,
        rbcd_descriptor: e
            .first_bytes("msDS-AllowedToActOnBehalfOfOtherIdentity")
            .map(|b| Bytes(b.to_vec())),
        gmsa_readers: e.first_bytes("msDS-GroupMSAMembership").map(|b| Bytes(b.to_vec())),
        sid_history,
        operating_system: opt_str(e, "operatingSystem")?,
        operating_system_version: opt_str(e, "operatingSystemVersion")?,
        dns_host_name: opt_str(e, "dNSHostName")?.map(|h| h.to_ascii_lowercase()),
        legacy_laps_expiration: filetime(e, ATTR_LEGACY_LAPS)?,
        windows_laps_expiration: filetime(e, ATTR_WINDOWS_LAPS)?,
        security_descriptor: None,
        description: opt_str(e, "description")?,
        has_mail: Some(e.first_str("mail")?.is_some()),
        password_attributes: PASSWORD_ATTRS.iter().filter(|a| e.has(a)).map(|a| (*a).to_owned()).collect(),
    })
}

/// Expects `member` to be complete (ranges already merged by the collector).
pub fn parse_group(e: &RawEntry) -> Result<Group> {
    Ok(Group {
        sam: req_str(e, "sAMAccountName")?,
        dn: e.dn.clone(),
        sid: req_sid(e, "objectSid")?,
        group_type: e.first_u32_bits("groupType")?.unwrap_or(0),
        admin_count: e.first_i64("adminCount")? == Some(1),
        members: e.strs("member")?,
        security_descriptor: None,
        when_created: generalized(e, "whenCreated")?,
    })
}

pub fn parse_foreign_principal(e: &RawEntry) -> Result<ForeignPrincipal> {
    Ok(ForeignPrincipal {
        dn: e.dn.clone(),
        sid: req_sid(e, "objectSid")?,
    })
}

pub fn parse_trust(e: &RawEntry) -> Result<Trust> {
    Ok(Trust {
        partner: req_str(e, "trustPartner")?,
        flat_name: opt_str(e, "flatName")?,
        direction: e.first_u32("trustDirection")?.unwrap_or(0),
        trust_type: e.first_u32("trustType")?.unwrap_or(0),
        attributes: e.first_u32_bits("trustAttributes")?.unwrap_or(0),
        sid: e
            .first_bytes("securityIdentifier")
            .map(|b| sid_from(e, "securityIdentifier", b))
            .transpose()?,
        when_created: generalized(e, "whenCreated")?,
        supported_enc_types: Some(e.first_u32_bits("msDS-SupportedEncryptionTypes")?.unwrap_or(0)),
        when_changed: generalized(e, "whenChanged")?,
    })
}

pub fn parse_domain_policy(e: &RawEntry) -> Result<PasswordPolicy> {
    let props = e.first_u32_bits("pwdProperties")?;
    Ok(PasswordPolicy {
        min_length: e.first_u32("minPwdLength")?,
        history_length: e.first_u32("pwdHistoryLength")?,
        complexity: props.map(|p| p & pwd_properties::COMPLEX != 0),
        reversible_encryption: props.map(|p| p & pwd_properties::STORE_CLEARTEXT != 0),
        max_age: interval(e, "maxPwdAge")?,
        min_age: interval(e, "minPwdAge")?,
        lockout_threshold: e.first_u32("lockoutThreshold")?,
        lockout_duration: interval(e, "lockoutDuration")?,
        lockout_window: interval(e, "lockOutObservationWindow")?,
    })
}

pub const CA_ATTRS: &[&str] = &["cn", "dNSHostName", "certificateTemplates", "nTSecurityDescriptor", "msPKI-Enrollment-Servers"];

pub const TEMPLATE_ATTRS: &[&str] = &[
    "cn",
    "displayName",
    "msPKI-Template-Schema-Version",
    "msPKI-Certificate-Name-Flag",
    "msPKI-Enrollment-Flag",
    "msPKI-RA-Signature",
    "pKIExtendedKeyUsage",
    "msPKI-Certificate-Application-Policy",
    "msPKI-Certificate-Policy",
    "nTSecurityDescriptor",
];

/// Finds `attr` in msDS-ReplAttributeMetaData values (one XML fragment per
/// attribute, e.g. `<pszAttributeName>dSASignature</pszAttributeName>
/// <dwVersion>3</dwVersion><ftimeLastOriginatingChange>2024-01-15T10:22:33Z</…>`).
pub fn repl_meta(values: &[String], attr: &str) -> Option<ReplMeta> {
    let tag = |v: &str, name: &str| -> Option<String> {
        let start = v.find(&format!("<{name}>"))? + name.len() + 2;
        let end = start + v.get(start..)?.find(&format!("</{name}>"))?;
        Some(v.get(start..end)?.trim().to_owned())
    };
    let v = values
        .iter()
        .find(|v| tag(v, "pszAttributeName").is_some_and(|n| n.eq_ignore_ascii_case(attr)))?;
    let version = tag(v, "dwVersion")?.parse().ok()?;
    // ISO 8601 → GeneralizedTime digits for the existing parser.
    let digits: String = tag(v, "ftimeLastOriginatingChange")?.chars().filter(char::is_ascii_digit).collect();
    let last_change = parse_generalized_time(&digits)?;
    Some(ReplMeta { version, last_change })
}

pub const GPO_ATTRS: &[&str] = &["cn", "displayName", "nTSecurityDescriptor"];

pub fn parse_gpo(e: &RawEntry) -> Result<Gpo> {
    Ok(Gpo {
        guid: req_str(e, "cn")?.to_ascii_uppercase(),
        name: opt_str(e, "displayName")?,
        dn: e.dn.clone(),
        security_descriptor: sd_of(e),
    })
}

/// GPO GUIDs ("{…}", upper case) of enabled links in a gPLink value:
/// `[LDAP://cn={GUID},cn=policies,cn=system,DC=…;0][…;1]` (flag 1 = link disabled).
pub fn gp_link_guids(gp_link: &str) -> Vec<String> {
    gp_link
        .split('[')
        .filter_map(|part| {
            let body = part.trim_end().strip_suffix(']')?;
            let (path, flags) = body.rsplit_once(';')?;
            if flags.trim().parse::<u32>().ok()? & 1 != 0 {
                return None;
            }
            let dn = strip_prefix_ci(path, "LDAP://")?;
            let cn = strip_prefix_ci(dn.split(',').next()?, "cn=")?;
            Some(cn.to_ascii_uppercase())
        })
        .collect()
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .and_then(|_| s.get(prefix.len()..))
}

pub const OID_LINK_ATTRS: &[&str] = &["displayName", "msPKI-Cert-Template-OID", "msDS-OIDToGroupLink"];

pub fn parse_oid_link(e: &RawEntry) -> Result<OidGroupLink> {
    Ok(OidGroupLink {
        oid: req_str(e, "msPKI-Cert-Template-OID")?,
        display_name: opt_str(e, "displayName")?,
        group_dn: req_str(e, "msDS-OIDToGroupLink")?,
    })
}

fn sd_of(e: &RawEntry) -> Option<Bytes> {
    e.first_bytes("nTSecurityDescriptor").map(|b| Bytes(b.to_vec()))
}

pub fn parse_ca(e: &RawEntry) -> Result<CertAuthority> {
    Ok(CertAuthority {
        name: req_str(e, "cn")?,
        dn: e.dn.clone(),
        dns_host_name: opt_str(e, "dNSHostName")?,
        templates: e.strs("certificateTemplates")?,
        // Each value is "priority\nauthType\nrenewalOnly\nURL[ URL…]".
        enrollment_urls: Some(
            e.strs("msPKI-Enrollment-Servers")?
                .iter()
                .flat_map(|v| v.split_whitespace())
                .filter(|p| p.contains("://"))
                .map(str::to_owned)
                .collect(),
        ),
        security_descriptor: sd_of(e),
    })
}

pub fn parse_template(e: &RawEntry) -> Result<CertTemplate> {
    Ok(CertTemplate {
        name: req_str(e, "cn")?,
        dn: e.dn.clone(),
        display_name: opt_str(e, "displayName")?,
        schema_version: e.first_u32("msPKI-Template-Schema-Version")?,
        name_flag: e.first_u32_bits("msPKI-Certificate-Name-Flag")?.unwrap_or(0),
        enrollment_flag: e.first_u32_bits("msPKI-Enrollment-Flag")?.unwrap_or(0),
        ra_signatures: e.first_u32("msPKI-RA-Signature")?.unwrap_or(0),
        ekus: e.strs("pKIExtendedKeyUsage")?,
        application_policies: e.strs("msPKI-Certificate-Application-Policy")?,
        issuance_policies: e.strs("msPKI-Certificate-Policy")?,
        security_descriptor: sd_of(e),
    })
}

pub fn parse_pso(e: &RawEntry) -> Result<FineGrainedPolicy> {
    Ok(FineGrainedPolicy {
        name: req_str(e, "cn")?,
        dn: e.dn.clone(),
        precedence: e.first_u32("msDS-PasswordSettingsPrecedence")?,
        policy: PasswordPolicy {
            min_length: e.first_u32("msDS-MinimumPasswordLength")?,
            history_length: e.first_u32("msDS-PasswordHistoryLength")?,
            complexity: e.first_bool("msDS-PasswordComplexityEnabled")?,
            reversible_encryption: e.first_bool("msDS-PasswordReversibleEncryptionEnabled")?,
            max_age: interval(e, "msDS-MaximumPasswordAge")?,
            min_age: interval(e, "msDS-MinimumPasswordAge")?,
            lockout_threshold: e.first_u32("msDS-LockoutThreshold")?,
            lockout_duration: interval(e, "msDS-LockoutDuration")?,
            lockout_window: interval(e, "msDS-LockoutObservationWindow")?,
        },
        applies_to: e.strs("msDS-PSOAppliesTo")?,
    })
}

/// RODC computer objects (userAccountControl bit PARTIAL_SECRETS_ACCOUNT = 67108864).
pub const RODC_FILTER: &str =
    "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=67108864))";
pub const ATTR_REVEALED_USERS: &str = "msDS-RevealedUsers";
pub const RODC_ATTRS: &[&str] = &[
    "sAMAccountName",
    "msDS-RevealOnDemandGroup",
    "msDS-NeverRevealGroup",
    ATTR_REVEALED_USERS,
    "msDS-KrbTgtLink",
];

/// DN of a DN-Binary value "B:<chars>:<hex>:<DN>"; a value without the "B:"
/// prefix is taken as a plain DN. None if the DN part is missing.
pub fn dn_binary_dn(v: &str) -> Option<&str> {
    if !v.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("B:")) {
        return Some(v);
    }
    v.splitn(4, ':').nth(3)
}

pub fn parse_rodc(e: &RawEntry) -> Result<Rodc> {
    Ok(Rodc {
        dn: e.dn.clone(),
        sam: req_str(e, "sAMAccountName")?,
        reveal_on_demand: e.strs("msDS-RevealOnDemandGroup")?,
        never_reveal: e.strs("msDS-NeverRevealGroup")?,
        revealed: e
            .strs(ATTR_REVEALED_USERS)?
            .iter()
            .filter_map(|v| dn_binary_dn(v))
            .map(str::to_owned)
            .collect(),
        krbtgt_dn: opt_str(e, "msDS-KrbTgtLink")?,
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;

    pub const DOMAIN_SID: &str = "S-1-5-21-1111-2222-3333";

    pub fn sid_bytes(s: &str) -> Vec<u8> {
        s.parse::<Sid>().unwrap().to_bytes()
    }

    pub fn user(sam: &str, rid: u32, uac: u32) -> RawEntry {
        RawEntry::new(&format!("CN={sam},CN=Users,DC=corp,DC=example"))
            .with("sAMAccountName", &[sam])
            .with_bin("objectSid", sid_bytes(&format!("{DOMAIN_SID}-{rid}")))
            .with("objectClass", &["top", "person", "organizationalPerson", "user"])
            .with("sAMAccountType", &["805306368"])
            .with("userAccountControl", &[&uac.to_string()])
            .with("primaryGroupID", &["513"])
    }

    pub fn computer(name: &str, rid: u32, uac: u32) -> RawEntry {
        RawEntry::new(&format!("CN={name},CN=Computers,DC=corp,DC=example"))
            .with("sAMAccountName", &[&format!("{name}$")])
            .with_bin("objectSid", sid_bytes(&format!("{DOMAIN_SID}-{rid}")))
            .with("objectClass", &["top", "person", "organizationalPerson", "user", "computer"])
            .with("sAMAccountType", &["805306369"])
            .with("userAccountControl", &[&uac.to_string()])
            .with("primaryGroupID", &["515"])
    }

    pub fn group(sam: &str, sid: &str, members: &[&str]) -> RawEntry {
        RawEntry::new(&format!("CN={sam},CN=Users,DC=corp,DC=example"))
            .with("sAMAccountName", &[sam])
            .with_bin("objectSid", sid_bytes(sid))
            .with("groupType", &["-2147483646"])
            .with("member", members)
    }

    pub fn domain() -> RawEntry {
        RawEntry::new("DC=corp,DC=example")
            .with_bin("objectSid", sid_bytes(DOMAIN_SID))
            .with("ms-DS-MachineAccountQuota", &["10"])
            .with("minPwdLength", &["7"])
            .with("pwdHistoryLength", &["24"])
            .with("maxPwdAge", &["-36288000000000"])
            .with("minPwdAge", &["-864000000000"])
            .with("lockoutThreshold", &["0"])
            .with("lockoutDuration", &["-18000000000"])
            .with("lockOutObservationWindow", &["-18000000000"])
            .with("pwdProperties", &["1"])
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::model::flags::uac;

    #[test]
    fn dn_binary_dn_variants() {
        assert_eq!(dn_binary_dn("B:8:00000001:CN=a,DC=x"), Some("CN=a,DC=x"));
        assert_eq!(dn_binary_dn("CN=plain,DC=x"), Some("CN=plain,DC=x"));
        assert_eq!(dn_binary_dn("B:8:00000001:CN=a:b,DC=x"), Some("CN=a:b,DC=x"));
        assert_eq!(dn_binary_dn("B:8"), None);
    }

    #[test]
    fn parse_rodc_full_and_minimal() {
        let dn = "CN=krbtgt_12345,CN=Users,DC=corp,DC=example";
        let e = computer("RODC01", 1105, uac::PARTIAL_SECRETS_ACCOUNT)
            .with("msDS-RevealOnDemandGroup", &["CN=Allowed RODC Password Replication Group,CN=Users,DC=corp,DC=example"])
            .with("msDS-NeverRevealGroup", &["CN=a", "CN=b"])
            .with("msDS-RevealedUsers", &["B:8:00000001:CN=alice,CN=Users,DC=corp,DC=example"])
            .with("msDS-KrbTgtLink", &[dn]);
        let r = parse_rodc(&e).unwrap();
        assert_eq!(r.sam, "RODC01$");
        assert_eq!(r.reveal_on_demand.len(), 1);
        assert_eq!(r.never_reveal.len(), 2);
        assert_eq!(r.revealed, vec!["CN=alice,CN=Users,DC=corp,DC=example"]);
        assert_eq!(r.krbtgt_dn.as_deref(), Some(dn));

        let min = RawEntry::new("CN=R2,DC=x").with("sAMAccountName", &["R2$"]);
        let r = parse_rodc(&min).unwrap();
        assert!(r.reveal_on_demand.is_empty() && r.never_reveal.is_empty() && r.revealed.is_empty());
        assert_eq!(r.krbtgt_dn, None);
        assert!(parse_rodc(&RawEntry::new("CN=R3,DC=x")).is_err());
    }

    #[test]
    fn rodc_filter_matches_uac_flag() {
        assert!(RODC_FILTER.contains(&uac::PARTIAL_SECRETS_ACCOUNT.to_string()));
    }

    #[test]
    fn gp_link_parsing() {
        let v = "[LDAP://cn={31b2f340-016d-11d2-945f-00c04fb984f9},cn=policies,cn=system,DC=corp,DC=example;0]\
                 [LDAP://CN={AAAA},CN=Policies,CN=System,DC=corp,DC=example;1]\
                 [LDAP://cn={BBBB},cn=policies,cn=system,DC=corp,DC=example;2]";
        assert_eq!(gp_link_guids(v), vec!["{31B2F340-016D-11D2-945F-00C04FB984F9}", "{BBBB}"]);
        assert!(gp_link_guids(" ").is_empty());
        assert!(gp_link_guids("[garbage]").is_empty());
    }

    #[test]
    fn password_attribute_names_only() {
        let e = user("legacy", 1200, uac::NORMAL_ACCOUNT).with("unixUserPassword", &["Geheim123"]);
        let a = parse_account(&e).unwrap();
        assert_eq!(a.password_attributes, vec!["unixUserPassword"]);
        assert!(!serde_json::to_string(&a).unwrap().contains("Geheim123"));
    }

    #[test]
    fn repl_meta_dsa_signature() {
        let xml = |name: &str, ver: u32, t: &str| {
            format!(
                "<DS_REPL_ATTR_META_DATA>\n\t<pszAttributeName>{name}</pszAttributeName>\n\t<dwVersion>{ver}</dwVersion>\n\t<ftimeLastOriginatingChange>{t}</ftimeLastOriginatingChange>\n</DS_REPL_ATTR_META_DATA>\n\0"
            )
        };
        let values = vec![xml("whenChanged", 9, "2025-01-01T00:00:00Z"), xml("dSASignature", 4, "2024-01-15T10:22:33Z")];
        let m = repl_meta(&values, "dSASignature").unwrap();
        assert_eq!(m.version, 4);
        assert_eq!(m.last_change, parse_generalized_time("20240115102233.0Z").unwrap());
        assert_eq!(repl_meta(&values, "missing"), None);
    }

    #[test]
    fn user_account() {
        let e = user("svc_sql", 1105, uac::NORMAL_ACCOUNT | uac::DONT_EXPIRE_PASSWORD)
            .with("adminCount", &["1"])
            .with("pwdLastSet", &["133000000000000000"])
            .with("lastLogonTimestamp", &["0"])
            .with("whenCreated", &["20230115083012.0Z"])
            .with("servicePrincipalName", &["MSSQLSvc/sql01.corp.example:1433"])
            .with("msDS-SupportedEncryptionTypes", &["4"])
            .with_bin("sIDHistory", sid_bytes("S-1-5-21-9-9-9-1000"));
        let a = parse_account(&e).unwrap();
        assert_eq!(a.kind, AccountKind::User);
        assert_eq!(a.sam, "svc_sql");
        assert_eq!(a.rid(), Some(1105));
        assert!(a.admin_count);
        assert!(a.has_flag(uac::DONT_EXPIRE_PASSWORD));
        assert_eq!(a.pwd_last_set, Some(1_655_526_400));
        assert_eq!(a.last_logon_timestamp, None);
        assert_eq!(a.when_created, Some(1_673_771_412));
        assert_eq!(a.spns.len(), 1);
        assert_eq!(a.supported_enc_types, Some(4));
        assert_eq!(a.sid_history[0].to_string(), "S-1-5-21-9-9-9-1000");
        assert_eq!(a.primary_group_rid, Some(513));
    }

    #[test]
    fn account_kinds() {
        let c = parse_account(&computer("WS01", 2001, uac::WORKSTATION_TRUST_ACCOUNT)).unwrap();
        assert_eq!(c.kind, AccountKind::Computer);

        let gmsa = computer("gmsa1", 2002, uac::WORKSTATION_TRUST_ACCOUNT)
            .with("objectClass", &["msDS-GroupManagedServiceAccount"]);
        assert_eq!(
            parse_account(&gmsa).unwrap().kind,
            AccountKind::GroupManagedServiceAccount
        );

        let mut trust = user("PARTNER$", 2003, uac::INTERDOMAIN_TRUST_ACCOUNT);
        trust.set("sAMAccountType", vec![b"805306370".to_vec()]);
        assert_eq!(parse_account(&trust).unwrap().kind, AccountKind::Trust);
    }

    #[test]
    fn computer_with_laps_and_os() {
        let e = computer("SRV01", 3001, uac::WORKSTATION_TRUST_ACCOUNT)
            .with("operatingSystem", &["Windows Server 2012 R2 Standard"])
            .with("dNSHostName", &["SRV01.corp.example"])
            .with(ATTR_LEGACY_LAPS, &["133000000000000000"]);
        let a = parse_account(&e).unwrap();
        assert_eq!(a.dns_host_name.as_deref(), Some("srv01.corp.example"));
        assert_eq!(a.legacy_laps_expiration, Some(1_655_526_400));
        assert_eq!(a.windows_laps_expiration, None);
    }

    #[test]
    fn missing_sid_is_error() {
        let e = RawEntry::new("CN=x")
            .with("sAMAccountName", &["x"])
            .with("userAccountControl", &["512"]);
        assert!(matches!(
            parse_account(&e),
            Err(AdqError::MissingAttribute { .. })
        ));
    }

    #[test]
    fn group_parsing() {
        let g = parse_group(&group(
            "Domain Admins",
            &format!("{DOMAIN_SID}-512"),
            &["CN=a,DC=corp,DC=example"],
        ))
        .unwrap();
        assert_eq!(g.sid.rid(), Some(512));
        assert_eq!(g.group_type, 0x8000_0002);
        assert_eq!(g.members.len(), 1);
    }

    #[test]
    fn domain_policy() {
        let p = parse_domain_policy(&domain()).unwrap();
        assert_eq!(p.min_length, Some(7));
        assert_eq!(p.max_age.and_then(AdInterval::days), Some(42));
        assert_eq!(p.min_age.and_then(AdInterval::days), Some(1));
        assert_eq!(p.complexity, Some(true));
        assert_eq!(p.reversible_encryption, Some(false));
        assert_eq!(p.lockout_threshold, Some(0));
        assert_eq!(p.lockout_duration.and_then(AdInterval::minutes), Some(30));
    }

    #[test]
    fn pso_and_trust() {
        let pso = RawEntry::new("CN=Admins-PSO,CN=Password Settings Container,CN=System,DC=corp,DC=example")
            .with("cn", &["Admins-PSO"])
            .with("msDS-PasswordSettingsPrecedence", &["10"])
            .with("msDS-MinimumPasswordLength", &["16"])
            .with("msDS-PasswordComplexityEnabled", &["TRUE"])
            .with("msDS-PasswordReversibleEncryptionEnabled", &["FALSE"])
            .with("msDS-MaximumPasswordAge", &["-9223372036854775808"])
            .with("msDS-PSOAppliesTo", &["CN=Domain Admins,CN=Users,DC=corp,DC=example"]);
        let p = parse_pso(&pso).unwrap();
        assert_eq!(p.policy.min_length, Some(16));
        assert_eq!(p.policy.max_age, Some(AdInterval::Never));
        assert_eq!(p.applies_to.len(), 1);

        let t = RawEntry::new("CN=partner.example,CN=System,DC=corp,DC=example")
            .with("trustPartner", &["partner.example"])
            .with("flatName", &["PARTNER"])
            .with("trustDirection", &["3"])
            .with("trustType", &["2"])
            .with("trustAttributes", &["8"])
            .with_bin("securityIdentifier", sid_bytes("S-1-5-21-7-8-9"));
        let t = parse_trust(&t).unwrap();
        assert_eq!(t.direction, 3);
        assert_eq!(t.attributes, 8);
        assert_eq!(t.sid.map(|s| s.to_string()).as_deref(), Some("S-1-5-21-7-8-9"));
    }

    #[test]
    fn laps_attrs_only_with_schema() {
        assert!(!account_attrs(false, false).contains(&ATTR_LEGACY_LAPS));
        let all = account_attrs(true, true);
        assert!(all.contains(&ATTR_LEGACY_LAPS) && all.contains(&ATTR_WINDOWS_LAPS));
    }
}

#[cfg(test)]
mod well_known_tests {
    use super::*;

    #[test]
    fn well_known_dn_picks_guid() {
        let v = vec![
            "B:32:A9D1CA15768811D1ADED00C04FD8D5CD:CN=Users,DC=corp,DC=example".to_owned(),
            "B:32:aa312825768811d1aded00c04fd8d5cd:OU=Rechner,DC=corp,DC=example".to_owned(),
        ];
        assert_eq!(well_known_dn(&v, WK_COMPUTERS).as_deref(), Some("OU=Rechner,DC=corp,DC=example"));
        assert_eq!(well_known_dn(&v, WK_USERS).as_deref(), Some("CN=Users,DC=corp,DC=example"));
        assert_eq!(well_known_dn(&[], WK_USERS), None);
    }
}
