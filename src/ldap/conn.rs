//! Live LDAP connection to a DC (ldap3, synchronous API).
//!
//! Auth:
//! - `Credentials::CurrentUser`: SASL GSSAPI via cross-krb5 → SSPI "Kerberos"
//!   on Windows, MIT/Heimdal GSSAPI on Linux. On port 389 the Kerberos
//!   confidentiality layer (sealing) is negotiated, which satisfies
//!   "LDAP server signing requirements". On LDAPS a channel binding token is sent.
//! - `Credentials::Simple`: simple bind, only over LDAPS (enforced in `app`).

use std::time::Duration;

use ldap3::adapters::PagedResults;
use ldap3::controls::RawControl;
use ldap3::exop::WhoAmI;
use ldap3::{LdapConn, LdapConnSettings, LdapResult, SearchEntry};

use super::rootdse::{ROOT_DSE_ATTRS, RootDse};
use super::{Directory, RawEntry, Scope, SearchRequest};
use crate::error::{AdqError, Result};

const OID_SD_FLAGS: &str = "1.2.840.113556.1.4.801";
const RC_NO_SUCH_OBJECT: u32 = 32;
const RC_INSUFFICIENT_ACCESS: u32 = 50;
const RC_INVALID_CREDENTIALS: u32 = 49;
const RC_STRONGER_AUTH_REQUIRED: u32 = 8;

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub host: String,
    pub ldaps: bool,
    /// Global Catalog port (3268, LDAPS 3269) instead of 389/636.
    pub global_catalog: bool,
    pub insecure_tls: bool,
    pub timeout: Duration,
    pub page_size: i32,
}

/// The password lives only in this value and is dropped right after bind.
pub enum Credentials {
    CurrentUser,
    Simple { user: String, password: String },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::CurrentUser => f.write_str("CurrentUser"),
            Credentials::Simple { user, .. } => {
                write!(f, "Simple {{ user: {user:?}, password: *** }}")
            }
        }
    }
}

pub struct AdConnection {
    conn: LdapConn,
    host: String,
    timeout: Duration,
    page_size: i32,
}

impl AdConnection {
    pub fn connect(opts: &ConnectOptions) -> Result<Self> {
        let (scheme, port) = match (opts.ldaps, opts.global_catalog) {
            (false, false) => ("ldap", 389),
            (true, false) => ("ldaps", 636),
            (false, true) => ("ldap", 3268),
            (true, true) => ("ldaps", 3269),
        };
        let url = format!("{scheme}://{}:{port}", opts.host);
        let settings = LdapConnSettings::new()
            .set_conn_timeout(opts.timeout)
            .set_no_tls_verify(opts.insecure_tls);
        let conn = LdapConn::with_settings(settings, &url)?;
        Ok(Self {
            conn,
            host: opts.host.clone(),
            timeout: opts.timeout,
            page_size: opts.page_size,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn read_root_dse(&mut self) -> Result<RootDse> {
        let req = SearchRequest::new("", Scope::Base, "(objectClass=*)", ROOT_DSE_ATTRS);
        let entries = self.search(&req)?;
        let entry = entries
            .first()
            .ok_or_else(|| AdqError::NoSuchObject("rootDSE".into()))?;
        RootDse::from_entry(entry)
    }

    /// `dc_fqdn` is used for the Kerberos SPN ldap/<dc_fqdn>.
    pub fn bind(&mut self, creds: Credentials, dc_fqdn: &str) -> Result<()> {
        let res = match creds {
            Credentials::CurrentUser => self.kerberos_bind(dc_fqdn)?,
            Credentials::Simple { user, password } => {
                if password.is_empty() {
                    // An empty password would silently become an anonymous bind.
                    return Err(AdqError::Auth("leeres Kennwort nicht erlaubt".into()));
                }
                let r = self
                    .conn
                    .with_timeout(self.timeout)
                    .simple_bind(&user, &password)?;
                drop(password);
                r
            }
        };
        match res.rc {
            0 => Ok(()),
            RC_INVALID_CREDENTIALS => Err(AdqError::Auth(format!(
                "Anmeldedaten abgelehnt ({})",
                res.text
            ))),
            RC_STRONGER_AUTH_REQUIRED => Err(AdqError::Auth(format!(
                "DC verlangt stärkere Authentifizierung/Signierung ({})",
                res.text
            ))),
            rc => Err(AdqError::LdapResult {
                op: "bind",
                target: self.host.clone(),
                rc,
                text: res.text,
            }),
        }
    }

    #[cfg(feature = "kerberos")]
    fn kerberos_bind(&mut self, dc_fqdn: &str) -> Result<LdapResult> {
        self.conn
            .with_timeout(self.timeout)
            .sasl_gssapi_bind(dc_fqdn)
            .map_err(|e| {
                AdqError::Auth(format!(
                    "Kerberos-Bind an ldap/{dc_fqdn} fehlgeschlagen: {e}. Prüfen: Domänenbenutzer \
                     angemeldet (klist), DC per FQDN erreichbar, Uhrzeit synchron. \
                     Alternative: --simple-bind"
                ))
            })
    }

    #[cfg(not(feature = "kerberos"))]
    fn kerberos_bind(&mut self, _dc_fqdn: &str) -> Result<LdapResult> {
        Err(AdqError::Auth(
            "Binary ohne Kerberos-Unterstützung gebaut; --simple-bind verwenden".into(),
        ))
    }

    /// Bound identity ("u:CORP\\user"), via RFC 4532 Who am I.
    pub fn whoami(&mut self) -> Result<String> {
        let (exop, _res) = self
            .conn
            .with_timeout(self.timeout)
            .extended(WhoAmI)?
            .success()?;
        Ok(exop
            .val
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default())
    }

    pub fn unbind(mut self) {
        // Best effort; the connection is dropped anyway.
        let _ = self.conn.unbind();
    }
}

fn check(op: &'static str, target: &str, res: LdapResult) -> Result<()> {
    match res.rc {
        0 => Ok(()),
        RC_NO_SUCH_OBJECT => Err(AdqError::NoSuchObject(target.to_owned())),
        RC_INSUFFICIENT_ACCESS => Err(AdqError::AccessDenied(target.to_owned())),
        rc => Err(AdqError::LdapResult {
            op,
            target: target.to_owned(),
            rc,
            text: res.text,
        }),
    }
}

/// BER value of the SD-Flags control: SEQUENCE { INTEGER flags }.
pub fn sd_flags_control_value(flags: u32) -> Vec<u8> {
    let mut int: Vec<u8> = flags.to_be_bytes().to_vec();
    // Minimal two's complement encoding of a non-negative integer.
    while int.len() > 1 && int[0] == 0 && int[1] & 0x80 == 0 {
        int.remove(0);
    }
    if int[0] & 0x80 != 0 {
        int.insert(0, 0);
    }
    // Length fits in one byte (max. 5 content bytes).
    let int_len = u8::try_from(int.len()).unwrap_or(5);
    let mut out = vec![0x30, int_len + 2, 0x02, int_len];
    out.extend_from_slice(&int);
    out
}

impl Directory for AdConnection {
    fn search(&mut self, req: &SearchRequest) -> Result<Vec<RawEntry>> {
        let scope = match req.scope {
            Scope::Base => ldap3::Scope::Base,
            Scope::OneLevel => ldap3::Scope::OneLevel,
            Scope::Subtree => ldap3::Scope::Subtree,
        };
        if let Some(flags) = req.sd_flags {
            self.conn.with_controls(RawControl {
                ctype: OID_SD_FLAGS.to_owned(),
                crit: true,
                val: Some(sd_flags_control_value(flags)),
            });
        }
        let attrs: Vec<String> = req.attrs.clone();
        let mut out = Vec::new();

        if req.scope == Scope::Base {
            let ldap3::SearchResult(entries, res) = self
                .conn
                .with_timeout(self.timeout)
                .search(&req.base, scope, &req.filter, attrs)?;
            check("search", &req.base, res)?;
            for re in entries {
                if !re.is_ref() && !re.is_intermediate() {
                    out.push(RawEntry::from(SearchEntry::construct(re)));
                }
            }
            return Ok(out);
        }

        let page_size = self.page_size;
        let timeout = self.timeout;
        let res = {
            let mut stream = self.conn.with_timeout(timeout).streaming_search_with(
                PagedResults::new(page_size),
                &req.base,
                scope,
                &req.filter,
                attrs,
            )?;
            while let Some(re) = stream.next()? {
                // Continuation references to other partitions (DomainDnsZones etc.) are skipped.
                if re.is_ref() || re.is_intermediate() {
                    continue;
                }
                out.push(RawEntry::from(SearchEntry::construct(re)));
            }
            stream.result()
        };
        check("search", &req.base, res)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sd_flags_ber() {
        assert_eq!(sd_flags_control_value(5), vec![0x30, 0x03, 0x02, 0x01, 0x05]);
        assert_eq!(sd_flags_control_value(0), vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        assert_eq!(
            sd_flags_control_value(0x80),
            vec![0x30, 0x04, 0x02, 0x02, 0x00, 0x80]
        );
        assert_eq!(
            sd_flags_control_value(0x1234),
            vec![0x30, 0x04, 0x02, 0x02, 0x12, 0x34]
        );
    }

    #[test]
    fn credentials_debug_hides_password() {
        let c = Credentials::Simple {
            user: "a@b".into(),
            password: "geheim".into(),
        };
        assert!(!format!("{c:?}").contains("geheim"));
    }
}
