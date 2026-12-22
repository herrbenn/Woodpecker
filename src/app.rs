//! Orchestration of a live run: discovery → connect → rootDSE → bind → collect.

use std::net::ToSocketAddrs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::collector::{self, CollectMeta};
use crate::config::Settings;
use crate::error::{AdqError, Result};
use crate::ldap::conn::{AdConnection, ConnectOptions, Credentials};
use crate::ldap::discovery::{DiscoveryInput, Target, resolve_target};
use crate::ldap::rootdse::RootDse;
use crate::model::Snapshot;
use crate::model::time::{format_date, now_unix};

pub fn collect_live(settings: &Settings, progress: &mut dyn FnMut(&str)) -> Result<Snapshot> {
    let input = DiscoveryInput::from_environment(settings.domain.clone(), settings.server.clone());
    let target = resolve_target(&input)?;
    progress(&format!("Zieldomäne: {}", target.domain));

    let (mut conn, root) = connect_first(&target, settings, progress)?;
    progress(&format!(
        "Verbunden mit {} ({})",
        root.dns_host_name,
        if settings.ldaps { "LDAPS" } else { "LDAP + Kerberos-Verschlüsselung" }
    ));

    let creds = credentials(settings)?;
    let method = match creds {
        Credentials::CurrentUser => "Kerberos (aktueller Benutzer)",
        Credentials::Simple { .. } => "Simple Bind",
    };
    conn.bind(creds, &root.dns_host_name)?;
    let collected_as = conn
        .whoami()
        .unwrap_or_else(|e| format!("unbekannt ({e})"));
    progress(&format!("Angemeldet als {collected_as} via {method}"));

    let meta = CollectMeta {
        server: root.dns_host_name.clone(),
        collected_as,
        collected_at: now_unix(),
    };
    let mut snap = collector::collect(&mut conn, &root, meta, progress)?;
    conn.unbind();

    progress("DNS: Adressen der Domain Controller …");
    snap.misc.dc_addresses = Some(
        snap.accounts
            .iter()
            .filter(|a| a.is_domain_controller())
            .filter_map(|a| a.dns_host_name.clone())
            .map(|host| {
                let ips = (host.as_str(), 0u16)
                    .to_socket_addrs()
                    .map(|addrs| addrs.map(|a| a.ip()).collect())
                    .unwrap_or_default();
                (host, ips)
            })
            .collect(),
    );

    progress("SYSVOL: Gruppenrichtlinien-Einstellungen (GPP-Kennwörter) …");
    let (dc, dom) = (&root.dns_host_name, &snap.domain.dns_name);
    // Both names end up in a UNC path: only strictly validated DNS names.
    if host_in_domain(dc, dom) {
        match collector::sysvol::scan(Path::new(&format!(r"\\{dc}\SYSVOL\{dom}"))) {
            Ok(s) => snap.sysvol = Some(s),
            Err(e) => snap.warnings.push(format!(
                "SYSVOL auf {dc} nicht lesbar ({e}); GPO-Checks nicht anwendbar. \
                 SMB nutzt das Windows-Anmeldekonto, nicht die Simple-Bind-Daten."
            )),
        }
    } else {
        snap.warnings.push(format!("SYSVOL nicht geprüft: DC-Name {dc} passt nicht zur Domäne {dom}."));
    }

    progress("Domain Controller: Dienste, Protokolle, Updatestand …");
    let hosts: Vec<String> = snap
        .accounts
        .iter()
        .filter(|a| a.is_domain_controller() && a.is_enabled())
        .filter_map(|a| a.dns_host_name.clone())
        .filter(|h| host_in_domain(h, &snap.domain.dns_name))
        .collect();
    // In parallel: an unreachable DC costs a long SMB timeout.
    let dc_hosts = std::thread::scope(|s| {
        let threads: Vec<_> = hosts.iter().map(|h| s.spawn(|| collector::hosts::dc(h))).collect();
        threads.into_iter().filter_map(|t| t.join().ok()).collect()
    });
    snap.misc.dc_hosts = Some(dc_hosts);

    if snap.sysvol.is_some() {
        progress("SYSVOL: Schreibrechte auf Skripte und Programme …");
        match collector::hosts::sysvol_acls(&format!(r"\\{}\SYSVOL\{}", root.dns_host_name, snap.domain.dns_name)) {
            Ok(a) => snap.misc.sysvol_acls = Some(a),
            Err(e) => snap.warnings.push(format!("Dateirechte in SYSVOL nicht lesbar: {e}")),
        }
    }

    if !snap.is_forest_root() {
        progress("Child-Domäne: Enterprise/Schema Admins über den Global Catalog …");
        if let Err(e) = forest_root_groups(&mut snap, &root.dns_host_name, settings) {
            snap.warnings.push(format!(
                "Enterprise/Schema Admins der Root-Domäne nicht ermittelt (Global Catalog {}): {e}. \
                 Mit --server einen DC angeben, der Global Catalog ist.",
                root.dns_host_name
            ));
        }
    }
    Ok(snap)
}

/// Second connection to the same DC on the GC port.
/// shortcut: assumes the DC is a GC (usual in small forests) and needs
/// Kerberos, since the simple-bind password is dropped after the first bind.
fn forest_root_groups(snap: &mut Snapshot, host: &str, settings: &Settings) -> Result<()> {
    if settings.simple_bind {
        return Err(AdqError::Auth("nur mit Kerberos-Anmeldung möglich".into()));
    }
    let mut gc = AdConnection::connect(&ConnectOptions {
        global_catalog: true,
        ..options(host, settings.ldaps, settings)
    })?;
    gc.bind(Credentials::CurrentUser, host)?;
    let res = collector::add_forest_root_groups(&mut gc, snap);
    gc.unbind();
    res
}

fn options(host: &str, ldaps: bool, settings: &Settings) -> ConnectOptions {
    ConnectOptions {
        host: host.to_owned(),
        ldaps,
        global_catalog: false,
        insecure_tls: settings.insecure_tls,
        timeout: Duration::from_secs(settings.timeout_secs),
        page_size: settings.page_size,
    }
}

/// Probe each candidate on 389 (anonymous rootDSE) to learn the DC FQDN.
/// With LDAPS, reconnect to that FQDN so the certificate name matches.
fn connect_first(
    target: &Target,
    settings: &Settings,
    progress: &mut dyn FnMut(&str),
) -> Result<(AdConnection, RootDse)> {
    let mut errors = Vec::new();
    for host in &target.candidates {
        match probe(host, &target.domain, settings) {
            Ok(v) => return Ok(v),
            Err(e) => {
                progress(&format!("  {host}: {e}"));
                errors.push(format!("{host}: {e}"));
            }
        }
    }
    Err(AdqError::Discovery(format!(
        "kein DC erreichbar ({})",
        errors.join("; ")
    )))
}

fn probe(host: &str, domain: &str, settings: &Settings) -> Result<(AdConnection, RootDse)> {
    // rootDSE is read before bind: never let it pick a host outside the
    // target domain (LDAPS target, Kerberos SPN, GC connection).
    let check = |root: &RootDse| -> Result<()> {
        if host_in_domain(&root.dns_host_name, domain) {
            Ok(())
        } else {
            Err(AdqError::Discovery(format!(
                "DC meldet Namen {} außerhalb der Domäne {domain}; abgebrochen",
                root.dns_host_name
            )))
        }
    };
    let plain = AdConnection::connect(&options(host, false, settings))
        .and_then(|mut c| c.read_root_dse().map(|r| (c, r)));
    if let Ok((_, root)) = &plain {
        check(root)?;
    }
    let (conn, root) = match plain {
        Ok((c, root)) if !settings.ldaps => (c, root),
        Ok((c, root)) => {
            drop(c);
            let mut tls = AdConnection::connect(&options(&root.dns_host_name, true, settings))?;
            let root = tls.read_root_dse()?;
            (tls, root)
        }
        // 389 blocked but LDAPS requested: try LDAPS directly.
        Err(_) if settings.ldaps => {
            let mut tls = AdConnection::connect(&options(host, true, settings))?;
            let root = tls.read_root_dse()?;
            (tls, root)
        }
        Err(e) => return Err(e),
    };
    check(&root)?;
    Ok((conn, root))
}

/// Strict DNS name check first: the host ends up in an ldap(s):// URL, so
/// "evil.example/x.corp.example" must not pass the suffix test.
fn host_in_domain(host: &str, domain: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    let valid = |s: &str| {
        !s.is_empty()
            && s.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    valid(&h) && valid(&d) && h.ends_with(&format!(".{d}"))
}

fn credentials(settings: &Settings) -> Result<Credentials> {
    if !settings.simple_bind {
        return Ok(Credentials::CurrentUser);
    }
    if !settings.ldaps {
        return Err(AdqError::Auth("Simple Bind nur über LDAPS".into()));
    }
    let user = match &settings.user {
        Some(u) => u.clone(),
        None => prompt_line("Benutzer (UPN oder DOMÄNE\\Benutzer): ")?,
    };
    if user.is_empty() {
        return Err(AdqError::Auth("kein Benutzer angegeben".into()));
    }
    let password = rpassword::prompt_password(format!("Kennwort für {user}: "))
        .map_err(|e| AdqError::Auth(format!("Kennwortabfrage fehlgeschlagen: {e}")))?;
    Ok(Credentials::Simple { user, password })
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_owned())
}

/// Woodpecker_<domain>_<YYYY-MM-DD>.<ext> (UTC date of collection).
pub fn output_path(dir: &Path, snap: &Snapshot, ext: &str) -> PathBuf {
    let domain: String = snap
        .domain
        .dns_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect();
    dir.join(format!(
        "Woodpecker_{domain}_{}.{ext}",
        format_date(snap.collected_at)
    ))
}

#[cfg(test)]
mod tests {
    use super::host_in_domain;

    #[test]
    fn dc_name_must_be_in_target_domain() {
        assert!(host_in_domain("dc01.corp.example", "corp.example"));
        assert!(host_in_domain("DC01.Corp.Example.", "corp.example"));
        assert!(!host_in_domain("evil.example", "corp.example"));
        assert!(!host_in_domain("dc01.evilcorp.example", "corp.example"));
        assert!(!host_in_domain("corp.example", "corp.example"));
        assert!(!host_in_domain("dc01.corp.example", ""));
        assert!(!host_in_domain("evil.example/x.corp.example", "corp.example"));
        assert!(!host_in_domain("evil.example:636#.corp.example", "corp.example"));
        assert!(!host_in_domain("evil.example?.corp.example", "corp.example"));
        assert!(!host_in_domain("a..corp.example", "corp.example"));
        assert!(!host_in_domain("-dc.corp.example", "corp.example"));
    }
}
