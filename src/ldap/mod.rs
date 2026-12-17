//! LDAP access layer.
//!
//! The collector talks only to the [`Directory`] trait. The live implementation
//! is [`conn::AdConnection`]; tests use an in-memory fake. This keeps all
//! parsing and collection logic testable without a real AD.

pub mod conn;
pub mod discovery;
pub mod entry;
pub mod rootdse;

pub use entry::RawEntry;

use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Base,
    OneLevel,
    Subtree,
}

/// SD-Flags control values (MS-ADTS 3.1.1.3.4.1.11, OID 1.2.840.113556.1.4.801).
pub mod sd_flags {
    pub const OWNER: u32 = 0x1;
    pub const GROUP: u32 = 0x2;
    pub const DACL: u32 = 0x4;
    pub const SACL: u32 = 0x8;
    /// What we read: owner + DACL. SACL would need SeSecurityPrivilege.
    pub const OWNER_AND_DACL: u32 = OWNER | DACL;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRequest {
    pub base: String,
    pub scope: Scope,
    pub filter: String,
    pub attrs: Vec<String>,
    /// Adds the SD-Flags control when set.
    pub sd_flags: Option<u32>,
}

impl SearchRequest {
    pub fn new(base: &str, scope: Scope, filter: &str, attrs: &[&str]) -> Self {
        Self {
            base: base.to_owned(),
            scope,
            filter: filter.to_owned(),
            attrs: attrs.iter().map(|a| (*a).to_owned()).collect(),
            sd_flags: None,
        }
    }

    pub fn with_sd_flags(mut self, flags: u32) -> Self {
        self.sd_flags = Some(flags);
        self
    }
}

/// Read-only directory access. There is intentionally no write method.
///
/// Error contract: a missing base returns `AdqError::NoSuchObject`,
/// insufficient rights return `AdqError::AccessDenied`.
pub trait Directory {
    /// Runs a search. Subtree/one-level searches must be paged by the
    /// implementation; the caller gets all entries.
    fn search(&mut self, req: &SearchRequest) -> Result<Vec<RawEntry>>;
}

/// Escapes a value for use inside an LDAP filter (RFC 4515).
pub fn escape_filter_value(v: &str) -> String {
    ldap3::ldap_escape(v).into_owned()
}

/// "DC=corp,DC=example" → "corp.example". Non-DC components are ignored.
pub fn dn_to_dns(dn: &str) -> String {
    dn.split(',')
        .filter_map(|rdn| {
            let (k, v) = rdn.trim().split_once('=')?;
            k.trim()
                .eq_ignore_ascii_case("DC")
                .then(|| v.trim().to_ascii_lowercase())
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dn_conversion() {
        assert_eq!(dn_to_dns("DC=Corp,DC=Example"), "corp.example");
        assert_eq!(dn_to_dns("CN=Users, DC=a,dc=b"), "a.b");
        assert_eq!(dn_to_dns(""), "");
    }

    #[test]
    fn filter_escaping() {
        assert_eq!(escape_filter_value("CN=a(b)*\\"), "CN=a\\28b\\29\\2a\\5c");
    }
}
