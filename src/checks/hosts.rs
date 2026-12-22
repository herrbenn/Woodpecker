//! DOM-038..043: settings read directly from the domain controllers.

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::collector::hosts::{CURRENT_VERSION, DNS_ZONES, LANMAN, MRXSMB10, NETBT, SCHANNEL, UNREADABLE};
use crate::model::misc::{DcHost, RegValue};

const NOT_READ: &str = "Keine Daten direkt von den Domain Controllern (älterer Snapshot, oder Zugriff \
                        auf Remote-Registry, ADMIN$ bzw. Pipe verweigert; dafür sind Adminrechte nötig).";

/// Calls `eval` per DC; `None` means "this DC could not be read".
fn per_dc(
    ctx: &Context<'_>,
    what: &str,
    eval: impl Fn(&DcHost) -> Option<Vec<(Severity, String)>>,
) -> Outcome {
    let Some(dcs) = &ctx.snap.misc.dc_hosts else {
        return Outcome::NotApplicable(NOT_READ.into());
    };
    let mut severity = Severity::Info;
    let mut affected = Vec::new();
    let mut unread = Vec::new();
    let mut bad = 0usize;
    for dc in dcs {
        match eval(dc) {
            None => unread.push(dc.host.as_str()),
            Some(found) if found.is_empty() => {}
            Some(found) => {
                bad += 1;
                for (s, detail) in found {
                    severity = severity.min(s);
                    affected.push(AffectedObject::new(dc.host.clone(), "", detail));
                }
            }
        }
    }
    if affected.is_empty() {
        // "Passed" only if every DC was actually read.
        return if unread.is_empty() && !dcs.is_empty() {
            Outcome::Pass
        } else {
            Outcome::NotApplicable(format!("{NOT_READ} Nicht gelesen: {}", unread.join(", ")))
        };
    }
    let note = if unread.is_empty() { String::new() } else { format!(" Nicht gelesen: {}.", unread.join(", ")) };
    Outcome::Finding { severity, summary: format!("{what} auf {bad} von {} Domain Controllern.{note}", dcs.len()), affected }
}

/// Data of a registry value; outer None = registry of this DC not read.
fn value<'a>(dc: &'a DcHost, key: &str, name: &str) -> Option<Option<&'a str>> {
    let reg = readable(dc, key)?;
    Some(
        reg.iter()
            .find(|v| v.key.eq_ignore_ascii_case(key) && v.name.eq_ignore_ascii_case(name))
            .map(|v| v.data.as_str()),
    )
}

/// The registry of this DC, unless it or the key (or a parent of it) was not readable.
fn readable<'a>(dc: &'a DcHost, key: &str) -> Option<&'a [RegValue]> {
    let reg = dc.registry.as_ref()?;
    let key = key.to_ascii_lowercase();
    let denied = reg
        .iter()
        .any(|v| v.name.is_empty() && v.data == UNREADABLE && key.starts_with(&v.key.to_ascii_lowercase()));
    (!denied).then_some(reg.as_slice())
}

fn dword(data: Option<&str>) -> Option<u32> {
    let d = data?;
    d.strip_prefix("0x").and_then(|h| u32::from_str_radix(h, 16).ok())
}

fn build(dc: &DcHost) -> Option<u32> {
    value(dc, CURRENT_VERSION, "CurrentBuildNumber")??.parse().ok()
}

pub struct DcSpooler;

static DOM_038: CheckMeta = CheckMeta {
    id: "DOM-038",
    title: "Druckwarteschlange läuft auf Domain Controllern",
    category: Category::DomainConfiguration,
    rationale: "Über den Spooler-Dienst lässt sich ein DC zur Anmeldung an einem fremden Rechner zwingen \
                (PrinterBug); zusammen mit Delegation oder Relay führt das zur Übernahme der Domäne. \
                Der Dienst war außerdem mehrfach selbst angreifbar (PrintNightmare).",
    recommendation: "Dienst „Druckwarteschlange“ auf allen DCs beenden und deaktivieren.",
    references: &["https://www.pingcastle.com/PingCastleFiles/ruleinfo/A-DC-Spooler.html"],
};

impl Check for DcSpooler {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_038
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        per_dc(ctx, "Druckwarteschlange erreichbar", |dc| {
            dc.spooler.map(|on| if on { vec![(Severity::High, "Spooler-Dienst läuft".to_owned())] } else { vec![] })
        })
    }
}

pub struct DcTlsProtocols;

static DOM_039: CheckMeta = CheckMeta {
    id: "DOM-039",
    title: "Veraltete TLS-/SSL-Protokolle auf Domain Controllern",
    category: Category::DomainConfiguration,
    rationale: "SSL 2.0/3.0 und TLS 1.0/1.1 sind gebrochen oder abgekündigt und erlauben Downgrade-Angriffe \
                auf LDAPS und andere Dienste des DCs.",
    recommendation: "Protokolle unter SCHANNEL\\Protocols\\<Protokoll>\\Server mit Enabled=0 abschalten, \
                     vorher alte LDAPS-Clients prüfen.",
    references: &["https://learn.microsoft.com/de-de/windows-server/security/tls/tls-registry-settings"],
};

impl Check for DcTlsProtocols {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_039
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // (protocol, first build where it is off unless enabled, severity)
        const PROTOCOLS: [(&str, u32, Severity); 4] = [
            ("SSL 2.0", 9200, Severity::Medium),
            ("SSL 3.0", 14393, Severity::Medium),
            ("TLS 1.0", 26100, Severity::Low),
            ("TLS 1.1", 26100, Severity::Low),
        ];
        per_dc(ctx, "Veraltete Protokolle aktiv", |dc| {
            let build = build(dc)?;
            let mut out = Vec::new();
            for (name, off_from, severity) in PROTOCOLS {
                let key = format!(r"{SCHANNEL}\{name}\Server");
                let how = match dword(value(dc, &key, "Enabled")?) {
                    Some(0) => continue,
                    Some(_) => "ausdrücklich aktiviert",
                    None if build < off_from => "Windows-Standard, nicht abgeschaltet",
                    None => continue,
                };
                out.push((severity, format!("{name}: {how}")));
            }
            Some(out)
        })
    }
}

pub struct DcSmb1;

static DOM_040: CheckMeta = CheckMeta {
    id: "DOM-040",
    title: "SMBv1 auf Domain Controllern aktiv",
    category: Category::DomainConfiguration,
    rationale: "SMBv1 kennt weder sichere Signierung noch Verschlüsselung und ist das Einfallstor \
                bekannter Wurm-Angriffe (EternalBlue).",
    recommendation: "Windows-Feature „SMB 1.0/CIFS“ auf allen DCs entfernen; vorher alte Geräte (Scanner, \
                     NAS) prüfen.",
    references: &["https://learn.microsoft.com/de-de/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"],
};

impl Check for DcSmb1 {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_040
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        per_dc(ctx, "SMBv1 aktiv", |dc| {
            let how = match dword(value(dc, LANMAN, "SMB1")?) {
                Some(0) => None,
                Some(_) => Some("Serverseite ausdrücklich aktiviert (SMB1=1)"),
                // Value absent: active as long as the SMB1 driver is installed and not disabled.
                None => dword(value(dc, MRXSMB10, "Start")?)
                    .filter(|&s| s != 4)
                    .map(|_| "SMBv1-Funktion ist installiert"),
            };
            Some(how.map(|h| (Severity::High, h.to_owned())).into_iter().collect())
        })
    }
}

pub struct DcNetbios;

static DOM_041: CheckMeta = CheckMeta {
    id: "DOM-041",
    title: "NetBIOS über TCP/IP auf Domain Controllern aktiv",
    category: Category::DomainConfiguration,
    rationale: "NetBIOS-Namensanfragen per Broadcast kann jeder im selben Netz beantworten und so \
                Anmeldungen abgreifen (Poisoning).",
    recommendation: "NetBIOS über TCP/IP an allen Netzwerkkarten deaktivieren (auch per DHCP-Option für Clients).",
    references: &["https://attack.mitre.org/techniques/T1557/001/"],
};

impl Check for DcNetbios {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_041
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        per_dc(ctx, "NetBIOS nicht deaktiviert", |dc| {
            let reg = readable(dc, NETBT)?;
            // NetbiosOptions: 0 = from DHCP (on by default), 1 = on, 2 = off.
            let open = reg
                .iter()
                .filter(|v| v.key.len() > NETBT.len() && v.key.to_ascii_lowercase().starts_with(&NETBT.to_ascii_lowercase()))
                .filter(|v| v.name.eq_ignore_ascii_case("NetbiosOptions") && dword(Some(&v.data)) != Some(2))
                .count();
            Some(if open == 0 { vec![] } else { vec![(Severity::Low, format!("an {open} Netzwerkschnittstellen nicht deaktiviert"))] })
        })
    }
}

pub struct DcPatchLevel;

static DOM_042: CheckMeta = CheckMeta {
    id: "DOM-042",
    title: "Updatestand der Domain Controller",
    category: Category::DomainConfiguration,
    rationale: "Ungepatchte DCs sind über bekannte Lücken (z. B. Zerologon, Kerberos-Fehler) angreifbar.",
    recommendation: "Aktuelle kumulative Updates auf allen DCs installieren und monatlich patchen.",
    references: &["https://msrc.microsoft.com/update-guide"],
};

impl Check for DcPatchLevel {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_042
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        per_dc(ctx, "Windows-Kern älter als 90 Tage", |dc| {
            // Date of ntoskrnl.exe = release date of the installed update, not the install date.
            let age = ctx.age_days(dc.kernel_date?);
            if age <= 90 {
                return Some(vec![]);
            }
            let ubr = value(dc, CURRENT_VERSION, "UBR").and_then(dword);
            let version = build(dc).zip(ubr).map(|(b, u)| format!(", Build {b}.{u}")).unwrap_or_default();
            let severity = if age > 365 { Severity::High } else { Severity::Medium };
            Some(vec![(severity, format!("ntoskrnl.exe ist {age} Tage alt{version}"))])
        })
    }
}

pub struct DnsZoneTransfer;

static DOM_043: CheckMeta = CheckMeta {
    id: "DOM-043",
    title: "DNS-Zonenübertragung erlaubt",
    category: Category::DomainConfiguration,
    rationale: "Mit einer Zonenübertragung erhält der Anfragende alle Namen und Adressen der Zone auf einmal.",
    recommendation: "Zonenübertragung abschalten oder auf benannte sekundäre DNS-Server beschränken.",
    references: &["https://learn.microsoft.com/de-de/windows-server/networking/dns/manage-dns-zones"],
};

impl Check for DnsZoneTransfer {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_043
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        per_dc(ctx, "Zonenübertragung erlaubt", |dc| {
            let reg = readable(dc, DNS_ZONES)?;
            let prefix = format!(r"{DNS_ZONES}\").to_ascii_lowercase();
            // SecureSecondaries: 0 = any server, 1 = the zone's name servers, 2 = listed, 3 = none.
            Some(
                reg.iter()
                    .filter(|v| v.name.eq_ignore_ascii_case("SecureSecondaries"))
                    .filter(|v| v.key.to_ascii_lowercase().starts_with(&prefix))
                    .filter_map(|v| {
                        let zone = v.key.get(prefix.len()..)?;
                        match dword(Some(&v.data))? {
                            0 => Some((Severity::High, format!("{zone}: an beliebige Server"))),
                            1 => Some((Severity::Low, format!("{zone}: an alle Namenserver der Zone"))),
                            _ => None,
                        }
                    })
                    .collect(),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::{base, days_ago};
    use crate::config::Thresholds;

    fn reg(key: &str, name: &str, data: &str) -> RegValue {
        RegValue { key: key.into(), name: name.into(), data: data.into() }
    }

    #[test]
    fn evaluates_dc_settings() {
        let mut snap = base();
        let t = Thresholds::default();
        assert!(matches!(DcSpooler.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));

        snap.misc.dc_hosts = Some(vec![DcHost {
            host: "dc01.corp.example".into(),
            spooler: Some(true),
            kernel_date: Some(days_ago(400)),
            registry: Some(vec![
                reg(CURRENT_VERSION, "CurrentBuildNumber", "17763"),
                reg(&format!(r"{SCHANNEL}\TLS 1.0\Server"), "Enabled", "0x0"),
                reg(MRXSMB10, "Start", "0x3"),
                reg(&format!(r"{NETBT}\Tcpip_{{a}}"), "NetbiosOptions", "0x2"),
                reg(&format!(r"{DNS_ZONES}\corp.example"), "SecureSecondaries", "0x0"),
            ]),
        }]);
        let ctx = Context::new(&snap, &t);
        let severity = |c: &dyn Check| match c.run(&ctx) {
            Outcome::Finding { severity, affected, .. } => Some((severity, affected.len())),
            _ => None,
        };
        assert_eq!(severity(&DcSpooler), Some((Severity::High, 1)));
        // Only TLS 1.1: TLS 1.0 is off, SSL is off by default on 17763.
        assert_eq!(severity(&DcTlsProtocols), Some((Severity::Low, 1)));
        assert_eq!(severity(&DcSmb1), Some((Severity::High, 1)));
        assert_eq!(DcNetbios.run(&ctx), Outcome::Pass);
        assert_eq!(severity(&DcPatchLevel), Some((Severity::High, 1)));
        assert_eq!(severity(&DnsZoneTransfer), Some((Severity::High, 1)));

        // A denied key is "not read", never "passed".
        if let Some(r) = snap.misc.dc_hosts.as_mut().and_then(|d| d[0].registry.as_mut()) {
            *r = vec![reg(NETBT, "", UNREADABLE), reg(DNS_ZONES, "", UNREADABLE)];
        }
        let ctx = Context::new(&snap, &t);
        assert!(matches!(DcNetbios.run(&ctx), Outcome::NotApplicable(_)));
        assert!(matches!(DnsZoneTransfer.run(&ctx), Outcome::NotApplicable(_)));
    }
}
