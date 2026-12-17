//! Target discovery without a DNS crate.
//!
//! Domain: explicit > USERDNSDOMAIN (Windows) > default_realm in /etc/krb5.conf.
//! DC candidates: explicit server > LOGONSERVER.<domain> (the DC that
//! authenticated the session) > <domain> itself (the domain name resolves to
//! all DCs via DNS A records). The final DC FQDN comes from rootDSE
//! dnsHostName after connecting; it is also the Kerberos SPN target.

use crate::error::{AdqError, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryInput {
    pub domain: Option<String>,
    pub server: Option<String>,
    pub env_user_dns_domain: Option<String>,
    pub env_logon_server: Option<String>,
    pub krb5_conf: Option<String>,
}

impl DiscoveryInput {
    pub fn from_environment(domain: Option<String>, server: Option<String>) -> Self {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let krb5_conf = if cfg!(windows) {
            None
        } else {
            std::fs::read_to_string("/etc/krb5.conf").ok()
        };
        Self {
            domain,
            server,
            env_user_dns_domain: env("USERDNSDOMAIN"),
            env_logon_server: env("LOGONSERVER"),
            krb5_conf,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub domain: String,
    /// Hosts to try in order.
    pub candidates: Vec<String>,
}

pub fn resolve_target(input: &DiscoveryInput) -> Result<Target> {
    let domain = input
        .domain
        .clone()
        .or_else(|| input.env_user_dns_domain.clone())
        .or_else(|| input.krb5_conf.as_deref().and_then(krb5_default_realm))
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .ok_or_else(|| {
            AdqError::Discovery(
                "Domäne nicht ermittelbar (kein Domänenbenutzer angemeldet?). --domain angeben."
                    .into(),
            )
        })?;

    let mut candidates = Vec::new();
    if let Some(s) = &input.server {
        candidates.push(s.clone());
    } else {
        if let Some(ls) = &input.env_logon_server {
            let name = ls.trim().trim_start_matches('\\').to_ascii_lowercase();
            if !name.is_empty() {
                let fqdn = if name.contains('.') {
                    name
                } else {
                    format!("{name}.{domain}")
                };
                candidates.push(fqdn);
            }
        }
        candidates.push(domain.clone());
    }
    candidates.dedup();
    Ok(Target { domain, candidates })
}

/// Extracts `default_realm` from the [libdefaults] section of krb5.conf.
pub fn krb5_default_realm(conf: &str) -> Option<String> {
    let mut in_libdefaults = false;
    for line in conf.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_libdefaults = line.eq_ignore_ascii_case("[libdefaults]");
            continue;
        }
        if !in_libdefaults {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            if k.trim().eq_ignore_ascii_case("default_realm") && !v.is_empty() {
                return Some(v.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_session() {
        let t = resolve_target(&DiscoveryInput {
            env_user_dns_domain: Some("CORP.EXAMPLE".into()),
            env_logon_server: Some("\\\\DC02".into()),
            ..DiscoveryInput::default()
        })
        .unwrap();
        assert_eq!(t.domain, "corp.example");
        assert_eq!(t.candidates, vec!["dc02.corp.example", "corp.example"]);
    }

    #[test]
    fn explicit_wins() {
        let t = resolve_target(&DiscoveryInput {
            domain: Some("other.example".into()),
            server: Some("dc9.other.example".into()),
            env_user_dns_domain: Some("CORP.EXAMPLE".into()),
            env_logon_server: Some("\\\\DC02".into()),
            ..DiscoveryInput::default()
        })
        .unwrap();
        assert_eq!(t.domain, "other.example");
        assert_eq!(t.candidates, vec!["dc9.other.example"]);
    }

    #[test]
    fn linux_krb5() {
        let conf = "[logging]\n default_realm = WRONG\n[libdefaults]\n  # c\n  default_realm = CORP.EXAMPLE\n  dns_lookup_kdc = true\n";
        assert_eq!(krb5_default_realm(conf).as_deref(), Some("CORP.EXAMPLE"));
        let t = resolve_target(&DiscoveryInput {
            krb5_conf: Some(conf.into()),
            ..DiscoveryInput::default()
        })
        .unwrap();
        assert_eq!(t.domain, "corp.example");
        assert_eq!(t.candidates, vec!["corp.example"]);
    }

    #[test]
    fn nothing_found() {
        assert!(matches!(
            resolve_target(&DiscoveryInput::default()),
            Err(AdqError::Discovery(_))
        ));
    }
}
