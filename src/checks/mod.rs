//! Security checks. Pure functions on the [`Snapshot`](crate::model::Snapshot) via [`Context`];
//! no network access, so every check is unit-testable.
//!
//! Adding a check: implement [`Check`] in one of the category modules (or a new one)
//! and add one line to [`registry`].

pub mod access;
pub mod accounts;
pub mod acl;
pub mod consistency;
pub mod context;
pub mod delegated;
pub mod delegation;
pub mod dns;
pub mod domain;
pub mod gpo;
pub mod gpo_pol;
pub mod gpo_policy;
pub mod hardening;
pub mod hosts;
pub mod hygiene;
pub mod kerberos;
pub mod misc;
pub mod exposure;
pub mod identity;
pub mod pki;
pub mod pki_certs;
pub mod privileged;
pub mod rodc;
pub mod services;
#[cfg(test)]
pub(crate) mod testutil;

use serde::{Deserialize, Serialize};

pub use context::Context;

use crate::model::Account;

/// Order = severity: `Critical < High < … < Info`, so `min()` is "worst".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Kritisch",
            Severity::High => "Hoch",
            Severity::Medium => "Mittel",
            Severity::Low => "Niedrig",
            Severity::Info => "Info",
        }
    }

    /// Points deducted from the category score (100 = no findings).
    pub fn penalty(self) -> u32 {
        match self {
            Severity::Critical => 40,
            Severity::High => 20,
            Severity::Medium => 10,
            Severity::Low => 3,
            Severity::Info => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    PrivilegedAccounts,
    KerberosDelegation,
    AccountHygiene,
    DomainConfiguration,
    Acl,
    Pki,
    GroupPolicy,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::PrivilegedAccounts,
        Category::KerberosDelegation,
        Category::AccountHygiene,
        Category::DomainConfiguration,
        Category::Acl,
        Category::Pki,
        Category::GroupPolicy,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::PrivilegedAccounts => "Privilegierte Konten",
            Category::KerberosDelegation => "Kerberos und Delegation",
            Category::AccountHygiene => "Konto-Hygiene",
            Category::DomainConfiguration => "Domänenkonfiguration",
            Category::Acl => "Berechtigungen (ACL)",
            Category::Pki => "Zertifikatsdienste (AD CS)",
            Category::GroupPolicy => "Gruppenrichtlinien (GPO/SYSVOL)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedObject {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl AffectedObject {
    pub fn new(name: impl Into<String>, dn: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            dn: dn.into(),
            detail: detail.into(),
        }
    }

    pub fn account(a: &Account, detail: impl Into<String>) -> Self {
        Self::new(a.sam.clone(), a.dn.clone(), detail)
    }
}

/// Static description of a check; texts go 1:1 into the report.
#[derive(Debug)]
pub struct CheckMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub category: Category,
    /// Why this is risky.
    pub rationale: &'static str,
    pub recommendation: &'static str,
    pub references: &'static [&'static str],
}

/// What a check returns.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Pass,
    NotApplicable(String),
    Finding {
        severity: Severity,
        summary: String,
        affected: Vec<AffectedObject>,
    },
}

pub trait Check: Sync {
    fn meta(&self) -> &'static CheckMeta;
    fn run(&self, ctx: &Context<'_>) -> Outcome;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Finding,
    Passed,
    NotApplicable,
}

/// One entry of the report (JSON and HTML).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub title: String,
    pub category: Category,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Befund (finding text) or reason for "not applicable".
    pub summary: String,
    #[serde(default)]
    pub affected: Vec<AffectedObject>,
    pub rationale: String,
    pub recommendation: String,
    #[serde(default)]
    pub references: Vec<String>,
}

pub fn registry() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(privileged::PrivilegedGroupMembers),
        Box::new(privileged::PrivilegedAccountCount),
        Box::new(privileged::PrivilegedDelegationProtection),
        Box::new(privileged::PrivilegedPasswordHygiene),
        Box::new(privileged::OrphanedAdminCount),
        Box::new(privileged::KrbtgtPasswordAge),
        Box::new(privileged::RecentPrivileged),
        Box::new(privileged::DisabledPrivileged),
        Box::new(hardening::UnusualPrimaryGroup),
        Box::new(hardening::PrivilegedGmsaReaders),
        Box::new(hardening::BuiltinAdminUsed),
        Box::new(kerberos::PrivilegedKerberoastable),
        Box::new(kerberos::UnprivilegedKerberoastable),
        Box::new(kerberos::AsRepRoastable),
        Box::new(delegation::UnconstrainedDelegation),
        Box::new(delegation::ConstrainedDelegation),
        Box::new(delegation::ResourceBasedDelegation),
        Box::new(delegation::KrbtgtDelegation),
        Box::new(delegation::WeakEncryptionTypes),
        Box::new(hygiene::PasswordNotRequired),
        Box::new(accounts::ReversibleEncryption),
        Box::new(accounts::PasswordNeverExpires),
        Box::new(accounts::InactiveUsers),
        Box::new(accounts::InactiveComputers),
        Box::new(accounts::UnsupportedOperatingSystems),
        Box::new(accounts::SidHistory),
        Box::new(hardening::GuestEnabled),
        Box::new(hardening::PasswordInDescription),
        Box::new(domain::DefaultPasswordPolicy),
        Box::new(domain::FineGrainedPolicies),
        Box::new(domain::MachineAccountQuota),
        Box::new(domain::FunctionalLevels),
        Box::new(domain::RecycleBin),
        Box::new(domain::LapsCoverage),
        Box::new(domain::Trusts),
        Box::new(domain::TrustTgtDelegation),
        Box::new(hardening::PreWindows2000Access),
        Box::new(hardening::AnonymousLdap),
        Box::new(hardening::DsHeuristicsMisc),
        Box::new(hardening::LastBackup),
        Box::new(hardening::StaleDcPassword),
        Box::new(hardening::AdminSdExMask),
        Box::new(domain::DefaultContainers),
        Box::new(domain::UnprotectedOus),
        Box::new(hardening::AzureSsoPassword),
        Box::new(hardening::NeverChangedPassword),
        Box::new(hardening::PasswordAttributes),
        Box::new(hardening::SmartcardStaleHash),
        Box::new(acl::DcSync),
        Box::new(acl::DomainRootRights),
        Box::new(acl::AdminSdHolderRights),
        Box::new(acl::PrivilegedObjectRights),
        Box::new(acl::PrivilegedObjectOwners),
        Box::new(pki::Esc1),
        Box::new(pki::Esc2),
        Box::new(pki::Esc3),
        Box::new(pki::Esc4),
        Box::new(pki::Esc5),
        Box::new(pki::Esc9),
        Box::new(pki::Esc15),
        Box::new(pki::Esc13),
        Box::new(pki_certs::WeakKeyLength),
        Box::new(pki_certs::WeakSignatureHash),
        Box::new(pki_certs::WeakKeyParameters),
        Box::new(gpo::GppPasswords),
        Box::new(gpo::LinkedGpoRights),
        Box::new(gpo::ScriptPasswords),
        Box::new(gpo::UnsafeSecurityOptions),
        Box::new(gpo::RiskyUserRights),
        Box::new(consistency::StaleComputerPassword),
        Box::new(consistency::ConflictObjects),
        Box::new(consistency::NoAesKeys),
        Box::new(consistency::SidHistoryAuditGroup),
        Box::new(consistency::InactiveDcs),
        Box::new(consistency::TooFewDcs),
        Box::new(consistency::InconsistentDcObjects),
        Box::new(dns::InsecureUpdateCoreZones),
        Box::new(dns::InsecureUpdateOtherZones),
        Box::new(dns::ZoneCreateChild),
        Box::new(dns::ZoneRights),
        Box::new(rodc::RodcRevealTier0),
        Box::new(rodc::RodcRevealedTier0),
        Box::new(rodc::RodcNeverRevealCoverage),
        Box::new(rodc::RodcKrbtgtAccount),
        Box::new(misc::SmartcardPwdRotation),
        Box::new(misc::NtfrsSysvol),
        Box::new(misc::JavaSchema),
        Box::new(misc::UnresolvedSidAces),
        Box::new(misc::DisplaySpecifierMenus),
        Box::new(gpo_pol::LlmnrNotDisabled),
        Box::new(gpo_pol::WsusHttp),
        Box::new(gpo_pol::PowerShellLogging),
        Box::new(gpo_pol::KerberosArmoring),
        Box::new(gpo_pol::HardenedPaths),
        Box::new(gpo_pol::DefenderDisabled),
        Box::new(gpo_pol::InsecureGuestLogons),
        Box::new(gpo_policy::DcAuditPolicy),
        Box::new(gpo_policy::RefusePasswordChange),
        Box::new(gpo_policy::NetSessionHardening),
        Box::new(gpo_policy::BroadGroupMembers),
        Box::new(gpo_policy::BroadPrivileges),
        Box::new(gpo_policy::ScriptExtensions),
        Box::new(identity::TrustWithoutAes),
        Box::new(identity::StaleTrustSecret),
        Box::new(identity::DownlevelTrust),
        Box::new(identity::ContainerClasses),
        Box::new(identity::DnsHostnameMismatch),
        Box::new(identity::UpnSamCollision),
        Box::new(identity::AdminWithMail),
        Box::new(exposure::BadSuccessor),
        Box::new(exposure::DcWithoutSubnet),
        Box::new(delegated::BroadOuRights),
        Box::new(delegated::DangerousExtendedRights),
        Box::new(delegated::NoServicePasswordPolicy),
        Box::new(delegated::UnknownSidHistory),
        Box::new(delegated::ComputersJoinedByUsers),
        Box::new(gpo_policy::CredManTrustedCaller),
        Box::new(gpo_pol::AsrRules),
        Box::new(gpo_pol::WsusUserProxy),
        Box::new(access::AdminLogonRestriction),
        Box::new(access::SysvolFileRights),
        Box::new(access::ServiceAdmins),
        Box::new(access::SyncedAdmins),
        Box::new(access::LapsReaders),
        Box::new(access::BroadGmsaReaders),
        Box::new(access::GpoLinkRights),
        Box::new(hosts::DcSpooler),
        Box::new(hosts::DcTlsProtocols),
        Box::new(hosts::DcSmb1),
        Box::new(hosts::DcNetbios),
        Box::new(hosts::DcPatchLevel),
        Box::new(hosts::DnsZoneTransfer),
        Box::new(gpo_pol::ScriptHostFirewall),
        Box::new(gpo_pol::RemoteDesktopLimits),
        Box::new(gpo_pol::ClientArmoring),
        Box::new(gpo::LdapChannelBinding),
        Box::new(misc::UnauthenticatedBind),
        Box::new(services::DnsAdmins),
        Box::new(services::HttpEnrollment),
        Box::new(services::DuplicateSpns),
        Box::new(services::FakedPasswordChange),
        Box::new(services::ForeignServers),
    ]
}

/// Runs all checks. Result order: findings by severity, then passed, then n/a; each by ID.
pub fn run_all(ctx: &Context<'_>, checks: &[Box<dyn Check>]) -> Vec<CheckResult> {
    let mut results: Vec<CheckResult> = checks
        .iter()
        .map(|c| {
            let m = c.meta();
            let (status, severity, summary, affected) = match c.run(ctx) {
                Outcome::Pass => (Status::Passed, None, "Keine Auffälligkeiten.".to_owned(), vec![]),
                Outcome::NotApplicable(why) => (Status::NotApplicable, None, why, vec![]),
                Outcome::Finding {
                    severity,
                    summary,
                    affected,
                } => (Status::Finding, Some(severity), summary, affected),
            };
            CheckResult {
                id: m.id.to_owned(),
                title: m.title.to_owned(),
                category: m.category,
                status,
                severity,
                summary,
                affected,
                rationale: m.rationale.to_owned(),
                recommendation: m.recommendation.to_owned(),
                references: m.references.iter().map(|r| (*r).to_owned()).collect(),
            }
        })
        .collect();
    results.sort_by(|a, b| {
        (a.status, a.severity.unwrap_or(Severity::Info), &a.id).cmp(&(
            b.status,
            b.severity.unwrap_or(Severity::Info),
            &b.id,
        ))
    });
    results
}

/// "Kennwort 812 Tage alt" / "Kennwort nie gesetzt".
pub(crate) fn pwd_age_text(ctx: &Context<'_>, a: &Account) -> String {
    match a.pwd_last_set {
        Some(t) => format!("Kennwort {} Tage alt", ctx.age_days(t)),
        None => "Kennwort nie gesetzt / Änderung bei Anmeldung erzwungen".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use crate::config::Thresholds;

    #[test]
    fn ids_unique_and_well_formed() {
        let reg = registry();
        let mut ids: Vec<_> = reg.iter().map(|c| c.meta().id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n, "doppelte Check-IDs");
        for c in &reg {
            let m = c.meta();
            assert!(!m.title.is_empty() && !m.rationale.is_empty() && !m.recommendation.is_empty());
        }
    }

    #[test]
    fn run_all_on_clean_domain_has_no_high_findings() {
        let snap = base();
        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        let res = run_all(&ctx, &registry());
        assert_eq!(res.len(), registry().len());
        assert!(res
            .iter()
            .all(|r| r.severity.is_none_or(|s| s >= Severity::Medium)));
    }

    #[test]
    fn severity_order_and_sorting() {
        assert!(Severity::Critical < Severity::Info);
        assert_eq!(Severity::High.min(Severity::Low), Severity::High);
        let mut snap = base();
        let mut roast = user("svc_roast", 2000);
        roast.uac |= crate::model::flags::uac::DONT_REQ_PREAUTH;
        snap.accounts.push(roast);
        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        let res = run_all(&ctx, &registry());
        assert_eq!(res[0].id, "KRB-003");
        assert_eq!(res[0].severity, Some(Severity::High));
        let first_pass = res.iter().position(|r| r.status != Status::Finding).unwrap();
        assert!(res[first_pass..].iter().all(|r| r.status != Status::Finding));
    }
}
