//! Fixture builders for check tests (no AD needed).

use crate::model::flags::uac;
use crate::model::sid::well_known as wk;
use crate::model::{
    Account, AccountKind, DomainInfo, ForestInfo, Group, PasswordPolicy, SNAPSHOT_FORMAT_VERSION,
    Sid, Snapshot,
};

/// 2025-12-17 10:00 UTC
pub const NOW: i64 = 1_765_965_600;
pub const DOMAIN_DN: &str = "DC=corp,DC=example";

pub fn dom_sid() -> Sid {
    Sid::new(5, &[21, 10, 20, 30])
}

pub fn days_ago(days: i64) -> i64 {
    NOW - days * 86_400
}

pub fn user(sam: &str, rid: u32) -> Account {
    Account {
        kind: AccountKind::User,
        sam: sam.to_owned(),
        dn: format!("CN={sam},CN=Users,{DOMAIN_DN}"),
        sid: dom_sid().with_rid(rid),
        upn: None,
        has_mail: None,
        display_name: None,
        uac: uac::NORMAL_ACCOUNT,
        primary_group_rid: Some(wk::RID_DOMAIN_USERS),
        admin_count: false,
        pwd_last_set: Some(days_ago(10)),
        last_logon_timestamp: Some(days_ago(1)),
        when_created: Some(days_ago(1000)),
        spns: vec![],
        supported_enc_types: None,
        allowed_to_delegate_to: vec![],
        rbcd_descriptor: None,
        gmsa_readers: None,
        sid_history: vec![],
        operating_system: None,
        operating_system_version: None,
        dns_host_name: None,
        legacy_laps_expiration: None,
        windows_laps_expiration: None,
        security_descriptor: None,
        description: None,
        password_attributes: vec![],
    }
}

pub fn computer(name: &str, rid: u32) -> Account {
    Account {
        kind: AccountKind::Computer,
        sam: format!("{name}$"),
        dn: format!("CN={name},CN=Computers,{DOMAIN_DN}"),
        uac: uac::WORKSTATION_TRUST_ACCOUNT,
        primary_group_rid: Some(wk::RID_DOMAIN_COMPUTERS),
        ..user(name, rid)
    }
}

pub fn group(sam: &str, sid: Sid, members: &[&str]) -> Group {
    Group {
        when_created: None,
        sam: sam.to_owned(),
        dn: format!("CN={sam},CN=Users,{DOMAIN_DN}"),
        sid,
        group_type: 0x8000_0002,
        admin_count: false,
        members: members.iter().map(|m| (*m).to_owned()).collect(),
        security_descriptor: None,
    }
}

/// Appends members to the domain group with the given RID.
pub fn set_group_members(snap: &mut Snapshot, rid: u32, members: &[&str]) {
    let sid = dom_sid().with_rid(rid);
    if let Some(g) = snap.groups.iter_mut().find(|g| g.sid == sid) {
        g.members.extend(members.iter().map(|m| (*m).to_owned()));
    }
}

/// Minimal healthy forest-root domain: Administrator (DA/EA/SA/Administrators),
/// disabled Guest, krbtgt with recent password, empty Protected Users.
pub fn base() -> Snapshot {
    let mut admin = user("Administrator", wk::RID_ADMINISTRATOR);
    admin.admin_count = true;
    let mut guest = user("Guest", wk::RID_GUEST);
    guest.uac |= uac::ACCOUNTDISABLE | uac::PASSWD_NOTREQD | uac::DONT_EXPIRE_PASSWORD;
    let mut krbtgt = user("krbtgt", wk::RID_KRBTGT);
    krbtgt.uac |= uac::ACCOUNTDISABLE;
    krbtgt.admin_count = true;
    krbtgt.pwd_last_set = Some(days_ago(30));
    krbtgt.spns = vec!["kadmin/changepw".into()];

    let mut da = group("Domain Admins", dom_sid().with_rid(wk::RID_DOMAIN_ADMINS), &[&admin.dn]);
    da.admin_count = true;
    let mut admins = group(
        "Administrators",
        wk::builtin(wk::BUILTIN_ADMINISTRATORS),
        &[&admin.dn, &da.dn],
    );
    admins.dn = format!("CN=Administrators,CN=Builtin,{DOMAIN_DN}");
    admins.admin_count = true;
    let ea = group("Enterprise Admins", dom_sid().with_rid(wk::RID_ENTERPRISE_ADMINS), &[&admin.dn]);
    let sa = group("Schema Admins", dom_sid().with_rid(wk::RID_SCHEMA_ADMINS), &[&admin.dn]);
    let pu = group("Protected Users", dom_sid().with_rid(wk::RID_PROTECTED_USERS), &[]);
    let du = group("Domain Users", dom_sid().with_rid(wk::RID_DOMAIN_USERS), &[]);

    Snapshot {
        format_version: SNAPSHOT_FORMAT_VERSION,
        tool_version: "test".into(),
        collected_at: NOW,
        server: "dc01.corp.example".into(),
        collected_as: "u:CORP\\auditor".into(),
        domain: DomainInfo {
            dns_name: "corp.example".into(),
            netbios_name: Some("CORP".into()),
            dn: DOMAIN_DN.into(),
            sid: dom_sid(),
            functional_level: Some(7),
            dc_functional_level: Some(10),
            machine_account_quota: Some(0),
            password_policy: PasswordPolicy::default(),
            security_descriptor: None,
            admin_sd_holder_sd: None,
            backup_meta: None,
        },
        forest: ForestInfo {
            root_domain_dn: DOMAIN_DN.into(),
            root_domain_dns: "corp.example".into(),
            root_domain_sid: None,
            configuration_dn: format!("CN=Configuration,{DOMAIN_DN}"),
            schema_dn: format!("CN=Schema,CN=Configuration,{DOMAIN_DN}"),
            functional_level: Some(7),
            recycle_bin_enabled: Some(true),
            legacy_laps_schema: false,
            windows_laps_schema: true,
            ds_heuristics: None,
        },
        accounts: vec![admin, guest, krbtgt],
        groups: vec![da, admins, ea, sa, pu, du],
        foreign_principals: vec![],
        trusts: vec![],
        fine_grained_policies: vec![],
        pki: None,
        sysvol: None,
        group_policy: None,
        org_units: None,
        dns_zones: None,
        rodcs: None,
        misc: Default::default(),
        warnings: vec![],
    }
}

/// Index of an account by sAMAccountName (panics in tests if missing).
pub fn idx(snap: &Snapshot, sam: &str) -> usize {
    snap.accounts
        .iter()
        .position(|a| a.sam == sam)
        .unwrap_or_else(|| panic!("{sam} fehlt"))
}
