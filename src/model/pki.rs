//! AD CS objects from CN=Public Key Services,CN=Services,<configuration NC>.

use serde::{Deserialize, Serialize};

use super::Bytes;

/// msPKI-Certificate-Name-Flag
pub mod name_flag {
    pub const ENROLLEE_SUPPLIES_SUBJECT: u32 = 0x0000_0001;
    pub const ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME: u32 = 0x0001_0000;
}

/// msPKI-Enrollment-Flag
pub mod enrollment_flag {
    /// Manager approval required.
    pub const PEND_ALL_REQUESTS: u32 = 0x0000_0002;
    /// No szOID_NTDS_CA_SECURITY_EXT in issued certificates (ESC9).
    pub const NO_SECURITY_EXTENSION: u32 = 0x0008_0000;
}

/// Extended key usages relevant for the ESC checks.
pub mod eku {
    pub const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
    pub const PKINIT_CLIENT_AUTH: &str = "1.3.6.1.5.2.3.4";
    pub const SMART_CARD_LOGON: &str = "1.3.6.1.4.1.311.20.2.2";
    pub const ANY_PURPOSE: &str = "2.5.29.37.0";
    pub const CERT_REQUEST_AGENT: &str = "1.3.6.1.4.1.311.20.2.1";
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Pki {
    /// pKIEnrollmentService objects (one per enterprise CA).
    pub authorities: Vec<CertAuthority>,
    pub templates: Vec<CertTemplate>,
    /// CN=NTAuthCertificates: CAs trusted for domain logon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntauth_sd: Option<Bytes>,
    /// CN=Certificate Templates container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub templates_container_sd: Option<Bytes>,
    /// Issuance policies (CN=OID) linked to a group via msDS-OIDToGroupLink.
    /// None = not read (older snapshot or no access).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid_group_links: Option<Vec<OidGroupLink>>,
    /// Derived facts of CA certificates (Enrollment Services, Certification
    /// Authorities, AIA). None = not read (older snapshot or no access).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certs: Option<Vec<CaCert>>,
    /// cACertificate values that could not be parsed.
    #[serde(default)]
    pub ca_certs_unreadable: u32,
}

/// One CA certificate; only derived facts, never the raw certificate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaCert {
    /// Container the certificate was found in.
    pub source: String,
    pub dn: String,
    pub subject_cn: String,
    /// issuer == subject
    pub is_root: bool,
    /// "RSA", "DSA", "EC" or OID.
    pub key_alg: String,
    /// 0 = unknown.
    pub key_bits: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exponent: Option<u64>,
    /// "MD2", "MD4", "MD5", "SHA-0", "SHA-1", "SHA-2" or "unbekannt".
    pub sig_hash: String,
    pub sig_oid: String,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
}

impl CaCert {
    /// None if `der` is not a readable certificate.
    pub fn from_der(der: &[u8], source: &str, dn: &str) -> Option<Self> {
        let f = super::x509::parse(der)?;
        Some(Self {
            source: source.to_owned(),
            dn: dn.to_owned(),
            subject_cn: f.subject_cn,
            is_root: f.self_signed,
            key_alg: f.key_alg,
            key_bits: f.key_bits,
            exponent: f.exponent,
            sig_hash: f.sig_hash,
            sig_oid: f.sig_oid,
            not_after: f.not_after,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OidGroupLink {
    /// msPKI-Cert-Template-OID
    pub oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// msDS-OIDToGroupLink
    pub group_dn: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertAuthority {
    pub name: String,
    pub dn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_host_name: Option<String>,
    /// cn of the published templates (certificateTemplates).
    #[serde(default)]
    pub templates: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
    /// URLs from msPKI-Enrollment-Servers; None = old snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_urls: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertTemplate {
    /// cn (the name CAs publish)
    pub name: String,
    pub dn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// msPKI-Template-Schema-Version (1 = legacy, not editable)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
    pub name_flag: u32,
    pub enrollment_flag: u32,
    /// msPKI-RA-Signature: number of authorized signatures required
    pub ra_signatures: u32,
    /// pKIExtendedKeyUsage
    #[serde(default)]
    pub ekus: Vec<String>,
    /// msPKI-Certificate-Application-Policy (v2+, takes precedence)
    #[serde(default)]
    pub application_policies: Vec<String>,
    /// msPKI-Certificate-Policy: issuance policy OIDs (ESC13)
    #[serde(default)]
    pub issuance_policies: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Bytes>,
}

impl CertTemplate {
    /// EKUs that end up in issued certificates.
    pub fn effective_ekus(&self) -> &[String] {
        if self.application_policies.is_empty() {
            &self.ekus
        } else {
            &self.application_policies
        }
    }

    /// No EKU or Any Purpose: usable for everything (ESC2).
    pub fn any_purpose(&self) -> bool {
        let e = self.effective_ekus();
        e.is_empty() || e.iter().any(|x| x == eku::ANY_PURPOSE)
    }

    /// Certificate can be used to log on (Kerberos PKINIT / Schannel).
    pub fn client_auth(&self) -> bool {
        self.any_purpose()
            || self.effective_ekus().iter().any(|x| {
                matches!(x.as_str(), eku::CLIENT_AUTH | eku::PKINIT_CLIENT_AUTH | eku::SMART_CARD_LOGON)
            })
    }

    pub fn enrollee_supplies_subject(&self) -> bool {
        self.name_flag
            & (name_flag::ENROLLEE_SUPPLIES_SUBJECT | name_flag::ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME)
            != 0
    }

    /// Issued without manager approval and without enrollment-agent signatures.
    pub fn issued_unattended(&self) -> bool {
        self.enrollment_flag & enrollment_flag::PEND_ALL_REQUESTS == 0 && self.ra_signatures == 0
    }
}
