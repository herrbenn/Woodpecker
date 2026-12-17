use thiserror::Error;

/// Library-wide error type. The binary wraps it in `anyhow` for context.
#[derive(Debug, Error)]
pub enum AdqError {
    #[error("LDAP: {0}")]
    Ldap(Box<ldap3::LdapError>),

    #[error("LDAP-Operation {op} auf '{target}' fehlgeschlagen: rc={rc} ({text})")]
    LdapResult {
        op: &'static str,
        target: String,
        rc: u32,
        text: String,
    },

    #[error("Zugriff verweigert auf '{0}'")]
    AccessDenied(String),

    #[error("Objekt nicht gefunden: '{0}'")]
    NoSuchObject(String),

    #[error("Ungültiger Wert in Attribut {attr} von '{dn}': {reason}")]
    InvalidData {
        dn: String,
        attr: String,
        reason: String,
    },

    #[error("Pflichtattribut {attr} fehlt bei '{dn}'")]
    MissingAttribute { dn: String, attr: String },

    #[error("Konfiguration: {0}")]
    Config(String),

    #[error("Domänenermittlung: {0}")]
    Discovery(String),

    #[error("Authentifizierung: {0}")]
    Auth(String),

    #[error("Snapshot: {0}")]
    Snapshot(String),

    #[error("E/A: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<ldap3::LdapError> for AdqError {
    fn from(e: ldap3::LdapError) -> Self {
        AdqError::Ldap(Box::new(e))
    }
}

pub type Result<T> = std::result::Result<T, AdqError>;

impl AdqError {
    pub fn invalid(dn: &str, attr: &str, reason: impl Into<String>) -> Self {
        AdqError::InvalidData {
            dn: dn.to_owned(),
            attr: attr.to_owned(),
            reason: reason.into(),
        }
    }

    pub fn missing(dn: &str, attr: &str) -> Self {
        AdqError::MissingAttribute {
            dn: dn.to_owned(),
            attr: attr.to_owned(),
        }
    }
}
