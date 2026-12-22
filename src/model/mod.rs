//! Internal data model. Filled once by the collector, then read by all checks.
//! The whole [`Snapshot`] is serializable, so analysis can run offline later.

pub mod bytes;
pub mod flags;
pub mod misc;
pub mod pki;
pub mod sd;
pub mod sid;
pub mod time;
pub mod x509;

use std::fs::File;
use std::io::{BufReader, BufWriter, Write as _};
use std::path::Path;

use serde::{Deserialize, Serialize};

pub use bytes::Bytes;
pub use sid::Sid;
pub use time::AdInterval;

use crate::error::{AdqError, Result};
use flags::uac;

/// Bump when a change breaks reading older snapshots.
pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub format_version: u32,
    pub tool_version: String,
    /// Unix seconds (UTC). All age calculations use this, not "now".
    pub collected_at: i64,
    /// DC that answered (dnsHostName from rootDSE).
    pub server: String,
    /// Identity from the LDAP "Who am I" operation.
    pub collected_as: String,
    pub domain: DomainInfo,
    pub forest: ForestInfo,
    pub accounts: Vec<Account>,
    pub groups: Vec<Group>,
    #[serde(default)]
    pub foreign_principals: Vec<ForeignPrincipal>,
    #[serde(default)]
    pub trusts: Vec<Trust>,
    #[serde(default)]
    pub fine_grained_policies: Vec<FineGrainedPolicy>,
    /// AD CS; None = not collected (snapshot before this feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki: Option<pki::Pki>,
    /// SYSVOL scan over SMB; None = not scanned (unreachable or older snapshot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysvol: Option<Sysvol>,
    /// GPOs from CN=Policies,CN=System; None = not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_policy: Option<GroupPolicy>,
    /// Default containers and OUs; None = not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_units: Option<OrgUnits>,
    /// DNS zones (dnsZone objects of the AD-integrated partitions); None = not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_zones: Option<DnsZones>,
    /// RODC password replication policy; None = not read (older snapshot or search failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rodcs: Option<Vec<Rodc>>,
    /// Small facts for DOM-027..030, PRIV-013.
    #[serde(default)]
    pub misc: misc::MiscInfo,
    /// Non-fatal collection problems (missing rights, unreadable containers).
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl Snapshot {
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut w = BufWriter::new(File::create(path)?);
        serde_json::to_writer_pretty(&mut w, self)?;
        w.flush()?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let f = File::open(path)?;
        let snap: Snapshot = serde_json::from_reader(BufReader::new(f))?;
        if snap.format_version > SNAPSHOT_FORMAT_VERSION {
            return Err(AdqError::Snapshot(format!(
                "Formatversion {} ist neuer als unterstützt ({SNAPSHOT_FORMAT_VERSION})",
                snap.format_version
            )));
        }
        Ok(snap)
    }

    pub fn is_forest_root(&self) -> bool {
        self.domain.dn.eq_ignore_ascii_case(&self.forest.root_domain_dn)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainInfo {
    pub dns_name: String,
    pub netbios_name: Option<String>,
    pub dn: String,
    pub sid: Sid,
    /// rootDSE domainFunctionality
    pub functional_level: Option<u32>,
    /// rootDSE domainControllerFunctionality of the queried DC
    pub dc_functional_level: Option<u32>,
    /// ms-DS-MachineAccountQuota
    pub machine_account_quota: Option<i64>,
    pub password_policy: PasswordPolicy,
    /// nTSecurityDescriptor (owner + DACL) of the domain root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
    /// nTSecurityDescriptor of CN=AdminSDHolder,CN=System.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_sd_holder_sd: Option<Bytes>,
    /// Replication metadata of dSASignature on the domain head; every backup
    /// through the AD backup API changes it. None = not readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_meta: Option<ReplMeta>,
}

/// Where new computers/users land (wellKnownObjects of the domain head) and
/// all organizational units with their deletion protection.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct OrgUnits {
    /// None = entry not readable.
    pub default_computers_dn: Option<String>,
    pub default_users_dn: Option<String>,
    pub ous: Vec<OrgUnit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgUnit {
    pub dn: String,
    /// Deny-delete ACE for Everyone present ("protect from accidental
    /// deletion"). None = security descriptor not readable.
    pub protected: Option<bool>,
    /// Owner + DACL; None = not readable or old snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
}

/// dnsZone objects from DomainDnsZones, ForestDnsZones and the legacy
/// CN=MicrosoftDNS,CN=System container.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DnsZones {
    pub zones: Vec<DnsZone>,
    /// Partitions that exist but could not be read.
    #[serde(default)]
    pub unreadable_partitions: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsZone {
    /// dc attribute, e.g. "corp.example" or "_msdcs.corp.example"
    pub name: String,
    pub dn: String,
    /// DSPROPERTY_ZONE_ALLOW_UPDATE: 0 = none, 1 = nonsecure and secure, 2 = secure only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_update: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GroupPolicy {
    pub gpos: Vec<Gpo>,
    /// GPO GUIDs (cn, "{…}") with an enabled link on the domain root.
    #[serde(default)]
    pub domain_links: Vec<String>,
    /// GPO GUIDs with an enabled link on OU=Domain Controllers.
    #[serde(default)]
    pub dc_ou_links: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gpo {
    /// cn = "{GUID}" (also the SYSVOL folder name)
    pub guid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub dn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
}

/// Result of scanning \\<DC>\SYSVOL\<domain>\Policies.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Sysvol {
    /// GPP files that were read.
    pub files_scanned: u32,
    /// Folders or files that could not be read (access denied, I/O error).
    pub unreadable: u32,
    pub gpp_passwords: Vec<GppPassword>,
    /// Scripts with patterns that typically carry a plaintext password.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_hints: Vec<ScriptHint>,
    /// Whitelisted security options from GptTmpl.inf ([Registry Values]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_settings: Vec<SecuritySetting>,
    /// Whitelisted user rights assignments from GptTmpl.inf ([Privilege Rights]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privilege_rights: Vec<PrivilegeRight>,
    // --- Registry.pol (GPO-006..GPO-012) ---
    /// Number of Policies\{GUID}\Machine\Registry.pol files that were parsed
    /// (0 = not read, e.g. older snapshot: absence checks must not fire).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pol_files: u32,
    /// Whitelisted Registry.pol settings (see collector::sysvol); key/value lower-case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_settings: Vec<PolicySetting>,
    // ---- GPO-013..GPO-018: whitelisted settings per GPO (GptTmpl.inf, audit.csv, GPP) ----
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpo_settings: Vec<GpoSettings>,
    // ---- end GPO-013..GPO-018 ----
    /// (GPO folder, server) of UNC paths in script lists and GPP Files.
    #[serde(default)]
    pub unc_servers: Vec<(String, String)>,
    /// Settings for GPO-023..026 were collected (false = snapshot from 0.3.1 or older).
    #[serde(default)]
    pub client_policies: bool,
    /// Root and intermediate CA certificates distributed by GPO; `dn` = GPO folder name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_certs: Vec<pki::CaCert>,
}


/// Whitelisted, non-secret settings of one GPO folder in SYSVOL.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GpoSettings {
    /// GPO folder name, e.g. {31B2F340-016D-11D2-945F-00C04FB984F9}
    pub gpo: String,
    /// GptTmpl.inf [Event Audit]: (AuditLogonEvents, 0..3; bit 1 = success, bit 2 = failure).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_audit: Vec<(String, u32)>,
    /// audit.csv: (subcategory GUID in braces, setting value 0..3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advanced_audit: Vec<(String, u32)>,
    /// GptTmpl.inf [Registry Values], whitelisted keys only: (lower-case key path, "type,value").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry: Vec<(String, String)>,
    /// GptTmpl.inf [Privilege Rights], watched rights only: (right, principals without leading *).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privileges: Vec<(String, Vec<String>)>,
    /// Members added to local groups (restricted groups, GPP Groups.xml).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_adds: Vec<GroupAdd>,
    /// GPP FolderOptions.xml: lower-case extensions re-associated with Notepad.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notepad_extensions: Vec<String>,
}

/// Principals a GPO adds to a (local) group. Names/SIDs only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupAdd {
    /// SID (without *) or name of the group.
    pub group: String,
    pub members: Vec<String>,
    /// "GptTmpl.inf" or "Groups.xml"
    pub source: String,
}

/// A user right (e.g. SeDebugPrivilege) and who a GPO grants it to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegeRight {
    /// GPO folder name, e.g. {31B2F340-016D-11D2-945F-00C04FB984F9}
    pub gpo: String,
    pub right: String,
    /// SID strings ("S-1-5-32-544") or account names, without the leading "*".
    pub principals: Vec<String>,
}

/// One security option set by a GPO (GptTmpl.inf), e.g. LmCompatibilityLevel=3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySetting {
    /// GPO folder name, e.g. {31B2F340-016D-11D2-945F-00C04FB984F9}
    pub gpo: String,
    /// Short name from the collector's whitelist, e.g. LmCompatibilityLevel.
    pub name: String,
    /// REG_DWORD data.
    pub value: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One whitelisted registry value from a GPO's Machine\Registry.pol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicySetting {
    /// GPO folder name, e.g. {31B2F340-016D-11D2-945F-00C04FB984F9}
    pub gpo: String,
    /// Registry key below HKLM, lower-case.
    pub key: String,
    /// Value name, lower-case.
    pub value: String,
    pub data: PolData,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PolData {
    Dword(u32),
    Text(String),
}

/// A script in SYSVOL that looks like it contains a password. Only the kind
/// of match is kept, never the line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScriptHint {
    /// Path relative to SYSVOL\<domain>, e.g. scripts\logon.bat
    pub file: String,
    pub hints: Vec<String>,
}

/// A GPP file with a non-empty cpassword (MS14-025). The value itself is
/// never stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GppPassword {
    /// GPO folder name, e.g. {31B2F340-016D-11D2-945F-00C04FB984F9}
    pub gpo: String,
    /// Path relative to Policies, e.g. {GUID}\Machine\Preferences\Groups\Groups.xml
    pub file: String,
    /// Number of cpassword entries in the file.
    pub entries: u32,
    /// Account names from userName/runAs/accountName attributes (not secret).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<String>,
}

/// One entry of msDS-ReplAttributeMetaData.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplMeta {
    /// dwVersion: 1 = never changed since creation.
    pub version: u32,
    /// ftimeLastOriginatingChange (Unix seconds).
    pub last_change: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForestInfo {
    pub root_domain_dn: String,
    pub root_domain_dns: String,
    /// Only set in a child domain, read from the Global Catalog. Enterprise/
    /// Schema Admins of the root are then part of `Snapshot::groups`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_domain_sid: Option<Sid>,
    pub configuration_dn: String,
    pub schema_dn: String,
    /// rootDSE forestFunctionality
    pub functional_level: Option<u32>,
    /// None = could not be determined (feature object missing or unreadable).
    pub recycle_bin_enabled: Option<bool>,
    /// Schema contains ms-Mcs-AdmPwdExpirationTime (legacy LAPS).
    pub legacy_laps_schema: bool,
    /// Schema contains msLAPS-PasswordExpirationTime (Windows LAPS).
    pub windows_laps_schema: bool,
    /// dSHeuristics of CN=Directory Service (None = not set, i.e. defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ds_heuristics: Option<String>,
}

/// Default domain policy or a PSO (same semantics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PasswordPolicy {
    pub min_length: Option<u32>,
    pub history_length: Option<u32>,
    pub complexity: Option<bool>,
    pub reversible_encryption: Option<bool>,
    pub max_age: Option<AdInterval>,
    pub min_age: Option<AdInterval>,
    /// 0 = no lockout
    pub lockout_threshold: Option<u32>,
    pub lockout_duration: Option<AdInterval>,
    pub lockout_window: Option<AdInterval>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    User,
    Computer,
    ManagedServiceAccount,
    GroupManagedServiceAccount,
    DelegatedManagedServiceAccount,
    /// Interdomain trust account (DOMAIN$ with sAMAccountType TRUST_ACCOUNT).
    Trust,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub kind: AccountKind,
    pub sam: String,
    pub dn: String,
    pub sid: Sid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether `mail` is set (the address is not stored); None = old snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_mail: Option<bool>,
    /// Names (never values) of set attributes that often hold plaintext
    /// passwords: userPassword, unixUserPassword, msSFU30Password.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_attributes: Vec<String>,
    pub uac: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_group_rid: Option<u32>,
    /// adminCount = 1
    pub admin_count: bool,
    /// None = never set / must change at next logon (pwdLastSet = 0)
    pub pwd_last_set: Option<i64>,
    pub last_logon_timestamp: Option<i64>,
    pub when_created: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_enc_types: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_to_delegate_to: Vec<String>,
    /// msDS-AllowedToActOnBehalfOfOtherIdentity (raw security descriptor)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbcd_descriptor: Option<Bytes>,
    /// msDS-GroupMSAMembership (raw SD): who may retrieve a gMSA password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gmsa_readers: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sid_history: Vec<Sid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operating_system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operating_system_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_host_name: Option<String>,
    /// ms-Mcs-AdmPwdExpirationTime (Unix seconds)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_laps_expiration: Option<i64>,
    /// msLAPS-PasswordExpirationTime (Unix seconds)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_laps_expiration: Option<i64>,
    /// nTSecurityDescriptor (owner + DACL), collected from M4 on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
}

impl Account {
    pub fn has_flag(&self, flag: u32) -> bool {
        self.uac & flag != 0
    }

    pub fn is_enabled(&self) -> bool {
        !self.has_flag(uac::ACCOUNTDISABLE)
    }

    /// Writable or read-only domain controller.
    pub fn is_domain_controller(&self) -> bool {
        self.kind == AccountKind::Computer
            && (self.has_flag(uac::SERVER_TRUST_ACCOUNT)
                || self.has_flag(uac::PARTIAL_SECRETS_ACCOUNT))
    }

    /// Seamless-SSO account of Entra ID: no real computer, rated by HYG-012 only.
    pub fn is_entra_sso(&self) -> bool {
        self.sam.eq_ignore_ascii_case("AZUREADSSOACC$")
    }

    pub fn is_rodc(&self) -> bool {
        self.kind == AccountKind::Computer && self.has_flag(uac::PARTIAL_SECRETS_ACCOUNT)
    }

    pub fn rid(&self) -> Option<u32> {
        self.sid.rid()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub sam: String,
    pub dn: String,
    pub sid: Sid,
    pub group_type: u32,
    pub admin_count: bool,
    /// Member DNs (complete, range retrieval already resolved).
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_created: Option<i64>,
}

/// Member from a trusted domain (CN=ForeignSecurityPrincipals).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForeignPrincipal {
    pub dn: String,
    pub sid: Sid,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trust {
    pub partner: String,
    pub flat_name: Option<String>,
    pub direction: u32,
    pub trust_type: u32,
    pub attributes: u32,
    pub sid: Option<Sid>,
    pub when_created: Option<i64>,
    /// msDS-SupportedEncryptionTypes (unset = `Some(0)`); None = old snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_enc_types: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_changed: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FineGrainedPolicy {
    pub name: String,
    pub dn: String,
    pub precedence: Option<u32>,
    pub policy: PasswordPolicy,
    /// msDS-PSOAppliesTo (DNs of users/groups)
    pub applies_to: Vec<String>,
}

/// Password replication policy of one RODC (msDS-* attributes of its computer object).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Rodc {
    pub dn: String,
    /// sAMAccountName, e.g. "RODC01$".
    pub sam: String,
    /// msDS-RevealOnDemandGroup: principals whose password may be cached (allow list).
    #[serde(default)]
    pub reveal_on_demand: Vec<String>,
    /// msDS-NeverRevealGroup: deny list (wins over the allow list).
    #[serde(default)]
    pub never_reveal: Vec<String>,
    /// msDS-RevealedUsers, DNs only: accounts whose secrets are already on the RODC.
    #[serde(default)]
    pub revealed: Vec<String>,
    /// msDS-KrbTgtLink: DN of this RODC's krbtgt_NNNNN account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub krbtgt_dn: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> Snapshot {
        let dom: Sid = "S-1-5-21-1-2-3".parse().unwrap();
        Snapshot {
            format_version: SNAPSHOT_FORMAT_VERSION,
            tool_version: "test".into(),
            collected_at: 1_765_965_600,
            server: "dc01.corp.example".into(),
            collected_as: "u:CORP\\auditor".into(),
            domain: DomainInfo {
                dns_name: "corp.example".into(),
                netbios_name: Some("CORP".into()),
                dn: "DC=corp,DC=example".into(),
                sid: dom.clone(),
                functional_level: Some(7),
                dc_functional_level: Some(10),
                machine_account_quota: Some(10),
                password_policy: PasswordPolicy {
                    min_length: Some(7),
                    max_age: Some(AdInterval::Seconds(3_628_800)),
                    ..PasswordPolicy::default()
                },
                security_descriptor: Some(Bytes(vec![1, 0, 4, 0x80])),
                admin_sd_holder_sd: None,
                backup_meta: None,
            },
            forest: ForestInfo {
                root_domain_dn: "DC=corp,DC=example".into(),
                root_domain_dns: "corp.example".into(),
                root_domain_sid: None,
                configuration_dn: "CN=Configuration,DC=corp,DC=example".into(),
                schema_dn: "CN=Schema,CN=Configuration,DC=corp,DC=example".into(),
                functional_level: Some(7),
                recycle_bin_enabled: Some(false),
                legacy_laps_schema: true,
                windows_laps_schema: false,
                ds_heuristics: None,
            },
            accounts: vec![Account {
                kind: AccountKind::Computer,
                sam: "DC01$".into(),
                dn: "CN=DC01,OU=Domain Controllers,DC=corp,DC=example".into(),
                sid: dom.with_rid(1000),
                upn: None,
                has_mail: Some(false),
                display_name: None,
                uac: uac::SERVER_TRUST_ACCOUNT | uac::TRUSTED_FOR_DELEGATION,
                primary_group_rid: Some(516),
                admin_count: false,
                pwd_last_set: Some(1_700_000_000),
                last_logon_timestamp: Some(1_765_000_000),
                when_created: Some(1_600_000_000),
                spns: vec!["ldap/dc01.corp.example".into()],
                supported_enc_types: Some(0x1c),
                allowed_to_delegate_to: vec![],
                rbcd_descriptor: Some(Bytes(vec![1, 0, 4, 0x80])),
                gmsa_readers: None,
                sid_history: vec![],
                operating_system: Some("Windows Server 2025 Standard".into()),
                operating_system_version: None,
                dns_host_name: Some("dc01.corp.example".into()),
                legacy_laps_expiration: None,
                windows_laps_expiration: None,
                security_descriptor: None,
                description: None,
                password_attributes: vec![],
            }],
            groups: vec![],
            foreign_principals: vec![],
            trusts: vec![],
            fine_grained_policies: vec![],
            pki: None,
            sysvol: None,
            group_policy: None,
            org_units: None,
            dns_zones: None,
            rodcs: Some(vec![Rodc {
                dn: "CN=RODC01,OU=Domain Controllers,DC=corp,DC=example".into(),
                sam: "RODC01$".into(),
                reveal_on_demand: vec!["CN=A".into()],
                never_reveal: vec!["CN=B".into()],
                revealed: vec!["CN=C".into()],
                krbtgt_dn: Some("CN=krbtgt_1".into()),
            }]),
            misc: Default::default(),
            warnings: vec!["Testwarnung".into()],
        }
    }

    #[test]
    fn snapshot_json_roundtrip() {
        let s = sample_snapshot();
        let json = serde_json::to_string(&s).unwrap();
        let back: Snapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
        assert!(back.is_forest_root());
        assert!(back.accounts[0].is_domain_controller());
        assert!(!back.accounts[0].is_rodc());
        assert!(back.accounts[0].is_enabled());
    }

    #[test]
    fn snapshot_without_rodcs_key_loads() {
        let mut s = sample_snapshot();
        s.rodcs = None;
        let v = serde_json::to_value(&s).unwrap();
        assert!(v.get("rodcs").is_none());
        assert_eq!(serde_json::from_value::<Snapshot>(v).unwrap().rodcs, None);
    }

    #[test]
    fn snapshot_file_roundtrip_and_version_check() {
        let dir = std::env::temp_dir().join(format!("Woodpecker-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snap.json");
        let mut s = sample_snapshot();
        s.save(&path).unwrap();
        assert_eq!(Snapshot::load(&path).unwrap(), s);

        s.format_version = SNAPSHOT_FORMAT_VERSION + 1;
        s.save(&path).unwrap();
        assert!(matches!(Snapshot::load(&path), Err(AdqError::Snapshot(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
