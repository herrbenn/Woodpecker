//! rootDSE: naming contexts, DC name and functional levels.
//! Readable anonymously before bind.

use super::entry::RawEntry;
use crate::error::{AdqError, Result};

pub const ROOT_DSE_ATTRS: &[&str] = &[
    "defaultNamingContext",
    "configurationNamingContext",
    "schemaNamingContext",
    "rootDomainNamingContext",
    "dnsHostName",
    "domainFunctionality",
    "forestFunctionality",
    "domainControllerFunctionality",
    "supportedSASLMechanisms",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootDse {
    pub default_nc: String,
    pub config_nc: String,
    pub schema_nc: String,
    pub root_domain_nc: String,
    /// FQDN of the answering DC; also the Kerberos SPN target (ldap/<fqdn>).
    pub dns_host_name: String,
    pub domain_functionality: Option<u32>,
    pub forest_functionality: Option<u32>,
    pub dc_functionality: Option<u32>,
    pub supported_sasl_mechanisms: Vec<String>,
}

impl RootDse {
    pub fn from_entry(e: &RawEntry) -> Result<Self> {
        let req = |name: &str| -> Result<String> {
            e.first_str(name)?
                .map(str::to_owned)
                .ok_or_else(|| AdqError::missing("rootDSE", name))
        };
        Ok(Self {
            default_nc: req("defaultNamingContext")?,
            config_nc: req("configurationNamingContext")?,
            schema_nc: req("schemaNamingContext")?,
            root_domain_nc: req("rootDomainNamingContext")?,
            dns_host_name: req("dnsHostName")?.to_ascii_lowercase(),
            domain_functionality: e.first_u32("domainFunctionality")?,
            forest_functionality: e.first_u32("forestFunctionality")?,
            dc_functionality: e.first_u32("domainControllerFunctionality")?,
            supported_sasl_mechanisms: e.strs("supportedSASLMechanisms")?,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fixture() -> RawEntry {
        RawEntry::new("")
            .with("defaultNamingContext", &["DC=corp,DC=example"])
            .with("configurationNamingContext", &["CN=Configuration,DC=corp,DC=example"])
            .with("schemaNamingContext", &["CN=Schema,CN=Configuration,DC=corp,DC=example"])
            .with("rootDomainNamingContext", &["DC=corp,DC=example"])
            .with("dnsHostName", &["DC01.corp.example"])
            .with("domainFunctionality", &["7"])
            .with("forestFunctionality", &["7"])
            .with("domainControllerFunctionality", &["10"])
            .with("supportedSASLMechanisms", &["GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"])
    }

    #[test]
    fn parse_rootdse() {
        let r = RootDse::from_entry(&fixture()).unwrap();
        assert_eq!(r.default_nc, "DC=corp,DC=example");
        assert_eq!(r.dns_host_name, "dc01.corp.example");
        assert_eq!(r.dc_functionality, Some(10));
        assert_eq!(r.supported_sasl_mechanisms.len(), 4);
    }

    #[test]
    fn missing_naming_context() {
        let e = RawEntry::new("").with("dnsHostName", &["dc"]);
        assert!(matches!(
            RootDse::from_entry(&e),
            Err(AdqError::MissingAttribute { .. })
        ));
    }
}
