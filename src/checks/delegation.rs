//! Category "Kerberos und Delegation" (M3 part): delegation and encryption types.

use std::collections::BTreeSet;

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::flags::{enc_types, uac};
use super::acl::Principals;
use crate::model::sd::SecurityDescriptor;
use crate::model::{Account, AccountKind};

const REF_DELEGATION: &str = "https://learn.microsoft.com/de-de/windows-server/security/kerberos/kerberos-constrained-delegation-overview";
const REF_SENSITIVE: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/appendix-f--securing-domain-admins-groups-in-active-directory";
const REF_ENCTYPES: &str = "https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/decrypting-the-selection-of-supported-kerberos-encryption-types/1628797";

fn kind_label(a: &Account) -> &'static str {
    match a.kind {
        AccountKind::User => "Benutzer",
        AccountKind::Computer => "Computer",
        AccountKind::ManagedServiceAccount => "MSA",
        AccountKind::GroupManagedServiceAccount => "gMSA",
        AccountKind::DelegatedManagedServiceAccount => "dMSA",
        AccountKind::Trust => "Trust-Konto",
    }
}

/// Lowercase FQDNs and short names of all domain controllers.
fn dc_hostnames(ctx: &Context<'_>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for (_, a) in ctx.accounts().filter(|(_, a)| a.is_domain_controller()) {
        set.insert(a.sam.trim_end_matches('$').to_ascii_lowercase());
        if let Some(h) = &a.dns_host_name {
            set.insert(h.to_ascii_lowercase());
        }
    }
    set
}

/// "cifs/dc01.corp.example:445/corp" → "dc01.corp.example"
fn spn_host(spn: &str) -> Option<String> {
    let rest = spn.split_once('/')?.1;
    let host = rest.split(['/', ':']).next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

// ---------------------------------------------------------------- KRB-004

pub struct UnconstrainedDelegation;

static KRB_004: CheckMeta = CheckMeta {
    id: "KRB-004",
    title: "Uneingeschränkte Delegation auf Nicht-DCs",
    category: Category::KerberosDelegation,
    rationale: "Systeme mit uneingeschränkter Delegation erhalten bei jeder Kerberos-Anmeldung \
                das vollständige TGT des Benutzers. Wer das System kompromittiert, kann diese \
                Tickets weiterverwenden – über erzwungene Anmeldungen (z. B. Druckerspooler-\
                Coercion) auch das TGT eines Domain Controllers und damit die Domäne übernehmen.",
    recommendation: "Uneingeschränkte Delegation entfernen und durch eingeschränkte bzw. \
                     ressourcenbasierte Delegation ersetzen. Admin-Konten als „vertraulich, kann \
                     nicht delegiert werden“ markieren bzw. in Protected Users aufnehmen.",
    references: &[REF_DELEGATION, REF_SENSITIVE],
};

impl Check for UnconstrainedDelegation {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_004
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<_> = ctx
            .accounts()
            .filter(|(_, a)| {
                a.is_enabled()
                    && a.has_flag(uac::TRUSTED_FOR_DELEGATION)
                    && !a.is_domain_controller()
                    && a.kind != AccountKind::Trust
            })
            .map(|(_, a)| {
                let host = a.dns_host_name.as_deref().unwrap_or("-");
                AffectedObject::account(a, format!("{}; {host}", kind_label(a)))
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::High,
            summary: format!(
                "{} aktivierte Konten außerhalb der Domain Controller mit uneingeschränkter Delegation.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- KRB-005

pub struct ConstrainedDelegation;

static KRB_005: CheckMeta = CheckMeta {
    id: "KRB-005",
    title: "Eingeschränkte Delegation (msDS-AllowedToDelegateTo)",
    category: Category::KerberosDelegation,
    rationale: "Ein Konto mit eingeschränkter Delegation darf sich gegenüber den eingetragenen \
                Diensten als beliebiger Benutzer ausgeben. Mit Protocol Transition („beliebiges \
                Authentifizierungsprotokoll“) braucht es dafür keine Anmeldung des Opfers. Zeigen \
                die Ziele auf Dienste eines Domain Controllers (ldap, cifs, host), führt die \
                Kompromittierung des Kontos direkt zur Übernahme der Domäne.",
    recommendation: "Delegationseinträge auf das Nötigste reduzieren, Protocol Transition nur wo \
                     zwingend erforderlich. Keine Delegation auf DC-Dienste. Betroffene Konten wie \
                     Tier-0-Systeme schützen; privilegierte Benutzer als „nicht delegierbar“ markieren.",
    references: &[REF_DELEGATION],
};

impl Check for ConstrainedDelegation {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_005
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let dcs = dc_hostnames(ctx);
        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            if !a.is_enabled() || a.allowed_to_delegate_to.is_empty() {
                continue;
            }
            let pt = a.has_flag(uac::TRUSTED_TO_AUTH_FOR_DELEGATION);
            let to_dc = a
                .allowed_to_delegate_to
                .iter()
                .filter_map(|s| spn_host(s))
                .any(|h| dcs.contains(&h));
            let sev = match (to_dc, pt) {
                (true, true) => Severity::Critical,
                (true, false) => Severity::High,
                (false, true) => Severity::Medium,
                (false, false) => Severity::Low,
            };
            severity = severity.min(sev);
            let mut targets = a
                .allowed_to_delegate_to
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            if a.allowed_to_delegate_to.len() > 5 {
                targets.push_str(&format!(" (+{})", a.allowed_to_delegate_to.len() - 5));
            }
            affected.push(AffectedObject::account(
                a,
                format!(
                    "{}; Ziele: {targets}; Protocol Transition: {}{}",
                    kind_label(a),
                    if pt { "ja" } else { "nein" },
                    if to_dc { "; ZIEL IST DOMAIN CONTROLLER" } else { "" }
                ),
            ));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} aktivierte Konten mit eingeschränkter Delegation.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- KRB-006

pub struct ResourceBasedDelegation;

static KRB_006: CheckMeta = CheckMeta {
    id: "KRB-006",
    title: "Ressourcenbasierte eingeschränkte Delegation (RBCD)",
    category: Category::KerberosDelegation,
    rationale: "msDS-AllowedToActOnBehalfOfOtherIdentity legt fest, welche Konten sich gegenüber \
                diesem Objekt als beliebiger Benutzer ausgeben dürfen. Das Attribut wird häufig \
                von Angreifern gesetzt (z. B. über Schreibrechte auf Computerobjekte in \
                Kombination mit MachineAccountQuota) und bleibt oft unbemerkt zurück.",
    recommendation: "Jeden Eintrag fachlich begründen lassen; unbekannte Einträge entfernen \
                     (Set-ADComputer <name> -PrincipalsAllowedToDelegateToAccount $null). \
                     Auf Domain Controllern darf das Attribut nicht gesetzt sein.",
    references: &[REF_DELEGATION],
};

impl Check for ResourceBasedDelegation {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_006
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let principals = Principals::new(ctx);
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            let Some(raw) = a.rbcd_descriptor.as_ref().filter(|d| !d.0.is_empty()) else {
                continue;
            };
            let allowed = match SecurityDescriptor::parse(&raw.0) {
                Ok(sd) => {
                    let names: Vec<String> = sd
                        .allow_aces()
                        .filter_map(|ace| ace.sid.as_ref())
                        .map(|s| principals.name(s))
                        .collect();
                    if names.is_empty() { "keine".to_owned() } else { names.join(", ") }
                }
                Err(e) => format!("nicht auswertbar ({e})"),
            };
            let mut detail = format!("{}; darf delegieren: {allowed}", kind_label(a));
            if a.is_domain_controller() {
                severity = Severity::High;
                detail.insert_str(0, "DOMAIN CONTROLLER; ");
            }
            if !a.is_enabled() {
                detail.push_str("; deaktiviert");
            }
            affected.push(AffectedObject::account(a, detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} Objekte mit gesetzter RBCD.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- KRB-007

pub struct WeakEncryptionTypes;

static KRB_007: CheckMeta = CheckMeta {
    id: "KRB-007",
    title: "Konten nur mit DES/RC4 oder USE_DES_KEY_ONLY",
    category: Category::KerberosDelegation,
    rationale: "DES ist gebrochen; RC4-Tickets lassen sich deutlich schneller offline knacken als \
                AES-Tickets. Microsoft deaktiviert RC4 schrittweise; Konten, die nur RC4 oder DES \
                beherrschen, sind dann nicht mehr nutzbar oder erzwingen unsichere Ausnahmen.",
    recommendation: "msDS-SupportedEncryptionTypes auf AES (0x18) setzen bzw. Wert entfernen, \
                     danach Kennwort ändern (damit AES-Schlüssel erzeugt werden). \
                     USE_DES_KEY_ONLY entfernen.",
    references: &[REF_ENCTYPES],
};

impl Check for WeakEncryptionTypes {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_007
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            if !a.is_enabled() || a.kind == AccountKind::Trust {
                continue;
            }
            let mut reasons = Vec::new();
            if a.has_flag(uac::USE_DES_KEY_ONLY) {
                severity = Severity::High;
                reasons.push("USE_DES_KEY_ONLY gesetzt".to_owned());
            }
            if let Some(e) = a.supported_enc_types.filter(|&e| e != 0) {
                if e & enc_types::AES_ANY == 0 {
                    if e & enc_types::RC4_HMAC == 0 {
                        severity = Severity::High;
                        reasons.push(format!("nur DES erlaubt (0x{e:X})"));
                    } else {
                        reasons.push(format!("kein AES erlaubt (0x{e:X})"));
                    }
                }
            }
            if !reasons.is_empty() {
                affected.push(AffectedObject::account(
                    a,
                    format!("{}; {}", kind_label(a), reasons.join("; ")),
                ));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} aktivierte Konten ohne AES.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- KRB-008

pub struct KrbtgtDelegation;

static KRB_008: CheckMeta = CheckMeta {
    id: "KRB-008",
    title: "Delegation auf den krbtgt-Dienst",
    category: Category::KerberosDelegation,
    rationale: "Darf ein Konto per eingeschränkter Delegation auf einen krbtgt-SPN delegieren, \
                kann es sich Ticket Granting Tickets für beliebige Benutzer – auch Administratoren – \
                ausstellen lassen. Das entspricht praktisch der Kontrolle über die Domäne und ist \
                ein bekannter Persistenzmechanismus.",
    recommendation: "Den krbtgt-Eintrag aus msDS-AllowedToDelegateTo entfernen und prüfen, wer ihn \
                     gesetzt hat. Betroffenes Konto als kompromittiert behandeln, krbtgt-Kennwort \
                     zweimal zurücksetzen.",
    references: &[REF_DELEGATION],
};

/// True if a delegation target is the ticket granting service under any of its names.
fn targets_krbtgt(spn: &str, krbtgt_spns: &[&str]) -> bool {
    let low = spn.to_ascii_lowercase();
    let class = low.split('/').next().unwrap_or_default();
    let kadmin = low.strip_prefix("kadmin/changepw").is_some_and(|r| r.is_empty() || r.starts_with(['/', '@']));
    class == "krbtgt" || class.starts_with("krbtgt_") || kadmin || krbtgt_spns.iter().any(|k| k.eq_ignore_ascii_case(spn))
}

impl Check for KrbtgtDelegation {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_008
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // shortcut: matches the service class "krbtgt" only, not other aliases of the KDC, upgrade if such a variant is known.
        // SPNs of krbtgt itself and of the RODC krbtgt_<n> accounts.
        let krbtgt_spns: Vec<&str> = ctx
            .accounts()
            .filter(|(_, a)| a.rid() == Some(502) || a.sam.to_ascii_lowercase().starts_with("krbtgt_"))
            .flat_map(|(_, a)| a.spns.iter().map(String::as_str))
            .collect();
        let affected: Vec<_> = ctx
            .accounts()
            .filter_map(|(_, a)| {
                let hits: Vec<&str> = a
                    .allowed_to_delegate_to
                    .iter()
                    .filter(|s| targets_krbtgt(s, &krbtgt_spns))
                    .map(String::as_str)
                    .collect();
                (!hits.is_empty()).then(|| {
                    let state = if a.is_enabled() { "aktiviert" } else { "deaktiviert" };
                    AffectedObject::account(a, format!("{}; {state}; Ziele: {}", kind_label(a), hits.join(", ")))
                })
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Critical,
            summary: format!("{} Konten dürfen auf krbtgt delegieren.", affected.len()),
            affected,
        }
    }
}

#[cfg(test)]
mod krb008_tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;

    fn run(snap: &crate::model::Snapshot) -> Outcome {
        let t = Thresholds::default();
        KrbtgtDelegation.run(&Context::new(snap, &t))
    }

    #[test]
    fn krbtgt_target() {
        let mut snap = base();
        assert_eq!(run(&snap), Outcome::Pass);
        let mut ok = user("svc_ok", 2000);
        ok.allowed_to_delegate_to = vec!["cifs/fs01.corp.example".into(), "http/krbtgt.corp.example".into()];
        snap.accounts.push(ok);
        assert_eq!(run(&snap), Outcome::Pass);
        let mut bad = user("svc_bad", 2001);
        bad.allowed_to_delegate_to = vec!["KRBTGT/CORP.EXAMPLE".into()];
        snap.accounts.push(bad);
        let Outcome::Finding { severity, affected, .. } = run(&snap) else { panic!() };
        assert_eq!(severity, Severity::Critical);
        assert_eq!(affected.len(), 1);
    }

    #[test]
    fn disabled_still_reported() {
        let mut snap = base();
        let mut bad = user("svc_bad", 2001);
        bad.uac |= uac::ACCOUNTDISABLE;
        bad.allowed_to_delegate_to = vec!["krbtgt/corp.example".into()];
        snap.accounts.push(bad);
        let Outcome::Finding { affected, .. } = run(&snap) else { panic!() };
        assert!(affected[0].detail.contains("deaktiviert"));
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::{Bytes, Snapshot};

    fn run(check: &dyn Check, snap: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        check.run(&Context::new(snap, &t))
    }

    fn sev(o: Outcome) -> (Severity, Vec<AffectedObject>) {
        match o {
            Outcome::Finding { severity, affected, .. } => (severity, affected),
            other => panic!("Befund erwartet: {other:?}"),
        }
    }

    fn dc() -> Account {
        let mut d = computer("DC01", 1000);
        d.uac = uac::SERVER_TRUST_ACCOUNT | uac::TRUSTED_FOR_DELEGATION;
        d.dns_host_name = Some("dc01.corp.example".into());
        d
    }

    #[test]
    fn spn_host_parsing() {
        assert_eq!(spn_host("cifs/DC01.corp.example:445/corp").as_deref(), Some("dc01.corp.example"));
        assert_eq!(spn_host("ldap/dc01").as_deref(), Some("dc01"));
        assert_eq!(spn_host("nohost"), None);
    }

    #[test]
    fn unconstrained_excludes_dcs() {
        let mut snap = base();
        snap.accounts.push(dc());
        assert_eq!(run(&UnconstrainedDelegation, &snap), Outcome::Pass);
        let mut srv = computer("APP01", 1001);
        srv.uac |= uac::TRUSTED_FOR_DELEGATION;
        snap.accounts.push(srv);
        let (s, a) = sev(run(&UnconstrainedDelegation, &snap));
        assert_eq!(s, Severity::High);
        assert_eq!(a[0].name, "APP01$");
    }

    #[test]
    fn constrained_to_dc_with_protocol_transition_is_critical() {
        let mut snap = base();
        snap.accounts.push(dc());
        let mut web = computer("WEB01", 1002);
        web.allowed_to_delegate_to = vec!["http/app.corp.example".into()];
        snap.accounts.push(web);
        assert_eq!(sev(run(&ConstrainedDelegation, &snap)).0, Severity::Low);

        let mut svc = user("svc_iis", 1003);
        svc.uac |= uac::TRUSTED_TO_AUTH_FOR_DELEGATION;
        svc.allowed_to_delegate_to = vec!["cifs/dc01.corp.example".into()];
        snap.accounts.push(svc);
        let (s, a) = sev(run(&ConstrainedDelegation, &snap));
        assert_eq!(s, Severity::Critical);
        assert!(a.iter().any(|o| o.detail.contains("ZIEL IST DOMAIN CONTROLLER")));
    }

    #[test]
    fn rbcd_on_dc_is_high() {
        use crate::model::sd::{build, rights};
        use crate::model::sid::well_known as wk;
        let mut snap = base();
        let fake = computer("FAKE01", 1003);
        let mut ws = computer("WS01", 1004);
        ws.rbcd_descriptor = Some(Bytes(build::sd(
            &wk::builtin(544),
            &[build::allow(&fake.sid, rights::FULL_CONTROL)],
        )));
        snap.accounts.extend([fake, ws]);
        let (s, a) = sev(run(&ResourceBasedDelegation, &snap));
        assert_eq!(s, Severity::Medium);
        assert!(a[0].detail.ends_with("darf delegieren: FAKE01$"), "{}", a[0].detail);
        let mut d = dc();
        d.rbcd_descriptor = Some(Bytes(vec![1]));
        snap.accounts.push(d);
        let (s, a) = sev(run(&ResourceBasedDelegation, &snap));
        assert_eq!(s, Severity::High);
        assert!(a.iter().any(|x| x.detail.contains("nicht auswertbar")));
    }

    #[test]
    fn weak_enctypes() {
        let mut snap = base();
        let mut aes = user("aes", 1005);
        aes.supported_enc_types = Some(0x18);
        let mut rc4 = user("rc4", 1006);
        rc4.supported_enc_types = Some(enc_types::RC4_HMAC);
        snap.accounts.extend([aes, rc4]);
        let (s, a) = sev(run(&WeakEncryptionTypes, &snap));
        assert_eq!(s, Severity::Medium);
        assert_eq!(a.len(), 1);
        let mut des = user("des", 1007);
        des.uac |= uac::USE_DES_KEY_ONLY;
        snap.accounts.push(des);
        assert_eq!(sev(run(&WeakEncryptionTypes, &snap)).0, Severity::High);
    }
}

#[cfg(test)]
mod krbtgt_target_tests {
    use super::targets_krbtgt;

    #[test]
    fn krbtgt_aliases_are_matched() {
        for spn in ["krbtgt/CORP", "KRBTGT_1234/x", "kadmin/changepw", "Kadmin/ChangePW@CORP", "alias/dc"] {
            assert!(targets_krbtgt(spn, &["alias/dc"]), "{spn}");
        }
        for spn in ["cifs/krbtgt", "kadmin/changepwx", "ldap/dc01"] {
            assert!(!targets_krbtgt(spn, &[]), "{spn}");
        }
    }
}
