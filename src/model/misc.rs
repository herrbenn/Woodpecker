//! Small forest/domain facts for DOM-027..030 and PRIV-013. Only derived or
//! whitelisted values; every field is `None` when not collected (old snapshot
//! or unreadable).

use serde::{Deserialize, Serialize};

use super::{Bytes, Sid};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MiscInfo {
    /// msDS-ExpirePasswordsOnSmartCardOnlyAccounts on the domain head
    /// (absent attribute = `Some(false)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smartcard_pwd_rotation: Option<bool>,
    /// CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System
    /// exists, i.e. SYSVOL is still replicated with NTFRS unless `dfsr_migration_flags` says otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysvol_uses_frs: Option<bool>,
    /// msDFSR-Flags of CN=DFSR-GlobalSettings,CN=System: 0 Start, 16 Prepared,
    /// 32 Redirected, 48 Eliminated; also `None` when the object or value is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dfsr_migration_flags: Option<i64>,
    /// lDAPDisplayNames in the schema that start with "java" (RFC 2713).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub java_schema: Option<Vec<String>>,
    /// adminContextMenu values of DisplaySpecifiers that contain a UNC path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_specifier_menus: Option<Vec<DisplayMenu>>,
    /// Schema classes derived from `container` that may be created below computers or users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_classes: Option<Vec<String>>,
    /// schemaIDGUID of msDS-DelegatedManagedServiceAccount; empty = schema has no such class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dmsa_class_guid: Option<Bytes>,
    /// Names of the subnet objects in CN=Sites, e.g. "10.0.0.0/24".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnets: Option<Vec<String>>,
    /// DC host names with their resolved addresses (empty = not resolvable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc_addresses: Option<Vec<(String, Vec<std::net::IpAddr>)>>,
    /// (DN, creator SID) of computers with mS-DS-CreatorSID, i.e. joined by a non-admin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joined_computers: Option<Vec<(String, Sid)>>,
    /// (user DN, server) of UNC logon scripts in scriptPath.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_script_servers: Option<Vec<(String, String)>>,
    /// DNs of enabled users whose pwdLastSet changed later than their password hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub faked_pwd_changes: Option<Vec<String>>,
    /// msDS-Other-Settings of CN=Directory Service contains DenyUnauthenticatedBind=1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_unauthenticated_bind: Option<bool>,
    /// GPO GUIDs with an enabled link on any OU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ou_links: Option<Vec<String>>,
    /// (DN, owner + DACL) of the site objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_sds: Option<Vec<(String, Bytes)>>,
    /// Users with ms-DS-ConsistencyGuid, i.e. synced by Entra Connect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_sids: Option<Vec<Sid>>,
    /// schemaIDGUIDs of the LAPS password attributes; empty = no such attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub laps_guids: Option<Vec<Bytes>>,
    /// Settings read directly from each DC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc_hosts: Option<Vec<DcHost>>,
    /// (path below SYSVOL\<domain>, security descriptor) of scripts and programs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysvol_acls: Option<Vec<(String, Bytes)>>,
}

/// Every field is `None` when the DC did not answer or access was denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcHost {
    pub host: String,
    /// Print spooler pipe exists.
    pub spooler: Option<bool>,
    /// Modification date of ntoskrnl.exe (Unix seconds).
    pub kernel_date: Option<i64>,
    /// Whitelisted registry values (see collector::hosts).
    pub registry: Option<Vec<RegValue>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegValue {
    /// Key below HKLM.
    pub key: String,
    pub name: String,
    /// As printed by `reg query`, DWORDs as 0x….
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayMenu {
    /// DN of the displaySpecifier object.
    pub dn: String,
    /// Raw adminContextMenu value: "<order>,<text>,<command>".
    pub value: String,
}
