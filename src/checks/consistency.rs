//! Konto-/DC-Konsistenz (PingCastle-Regeln S-PwdLastSet-*, S-Duplicate, S-AesNotEnabled,
//! S-Domain$$$, S-DC-Inactive, A-NotEnoughDC, S-DCRegistration). Nur vorhandene Snapshot-Daten.

use super::accounts::{inactive_detail, inactive_limit};
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::flags::uac;
use crate::model::{Account, AccountKind};

const REF_DC_PWD: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/windows-security/disable-machine-account-password-changes";
const REF_AES: &str = "https://learn.microsoft.com/de-de/windows-server/security/kerberos/preventing-kerberos-change-password-that-uses-rc4-secret-keys";
const REF_SIDHIST: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/manage/component-updates/sid-history-and-auditing";
const REF_DC_PLAN: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/planning-domain-controller-capacity";
const REF_CONFLICT: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/fix-active-directory-replication-errors";

const DAY: i64 = 86_400;
/// shortcut: feste Schwellen wie bei PingCastle (45/90 Tage, 3 Jahre Cluster), nicht konfigurierbar; bei Bedarf nach `Thresholds` verschieben.
const PWD_WARN_DAYS: i64 = 45;
const PWD_HIGH_DAYS: i64 = 90;
const CLUSTER_DAYS: i64 = 3 * 365;
/// shortcut: fest 45 Tage wie PingCastle; lastLogonTimestamp hat bis zu 14 Tage Verzögerung, bei Fehlalarmen anheben.
const DC_INACTIVE_DAYS: i64 = 45;

/// Entra-ID-Kerberos-Platzhalter (RODC-Objekt AzureADKerberos), kein echter DC.
fn is_entra_fake_dc(a: &Account) -> bool {
    // Exactly this object in its RODC shape; a name alone must not hide a DC.
    a.sam.eq_ignore_ascii_case("AzureADKerberos$") && a.is_rodc() && !a.has_flag(uac::SERVER_TRUST_ACCOUNT)
}

fn real_dcs<'a>(ctx: &'a Context<'_>) -> impl Iterator<Item = &'a Account> {
    ctx.snap.accounts.iter().filter(|a| a.is_domain_controller() && !is_entra_fake_dc(a))
}

// ---------------------------------------------------------------- HYG-014

pub struct StaleComputerPassword;

static HYG_014: CheckMeta = CheckMeta {
    id: "HYG-014",
    title: "Computerkonten ohne Kennwortwechsel (>45 / >90 Tage)",
    category: Category::AccountHygiene,
    rationale: "Windows-Computer ändern ihr Kennwort standardmäßig alle 30 Tage. Ein aktives \
                Konto mit viel älterem Kennwort deutet auf abgeschaltete Kennwortänderung, \
                geklonte Systeme oder ein zweckentfremdetes Konto hin; ein bekanntes altes \
                Kennwort erlaubt Anmeldung als dieser Computer.",
    recommendation: "Richtlinie „Änderungen von Computerkontokennwörtern deaktivieren“ und die \
                     Registry-Einstellung DisablePasswordChange prüfen; Kennwort mit \
                     Reset-ComputerMachinePassword erneuern. Bei Nicht-Windows-Systemen \
                     (Appliances, Samba) Ausnahme dokumentieren.",
    references: &[REF_DC_PWD],
};

impl Check for StaleComputerPassword {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_014
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let limit = inactive_limit(ctx);
        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            if a.kind != AccountKind::Computer || !a.is_enabled() || a.is_domain_controller() {
                continue;
            }
            // Nur aktive Computer (HYG-005-Logik), sonst Doppelmeldung/Rauschen.
            let (Some(logon), Some(pwd), Some(created)) =
                (a.last_logon_timestamp, a.pwd_last_set, a.when_created)
            else {
                continue;
            };
            if inactive_detail(ctx, a, limit).is_some() || ctx.age_days(created) <= PWD_WARN_DAYS {
                continue;
            }
            // Abstand zur letzten Anmeldung, nicht zu „jetzt“: Offline-Rechner fallen nicht auf.
            let gap = (logon - pwd) / DAY;
            if gap < PWD_WARN_DAYS {
                continue;
            }
            let mut detail = format!("Kennwort {gap} Tage älter als letzte Anmeldung");
            if gap >= PWD_HIGH_DAYS {
                severity = Severity::Medium;
            }
            if gap >= CLUSTER_DAYS && ctx.age_days(created) >= CLUSTER_DAYS {
                detail.push_str("; Cluster-Namensobjekt möglich");
            }
            affected.push(AffectedObject::account(a, detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} aktive Computerkonten mit Kennwort, das mindestens {PWD_WARN_DAYS} Tage älter als die letzte Anmeldung ist.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-015

pub struct ConflictObjects;

static HYG_015: CheckMeta = CheckMeta {
    id: "HYG-015",
    title: "Replikationskonflikt-Objekte (CNF) und Duplikate",
    category: Category::AccountHygiene,
    rationale: "Wurde dasselbe Objekt auf zwei DCs gleichzeitig angelegt, benennt AD den \
                Verlierer in „…\\0ACNF:<GUID>“ um. Solche Objekte bleiben mit gültiger SID und \
                Rechten bestehen, werden selten bemerkt und deuten auf Replikationsprobleme hin.",
    recommendation: "Konfliktobjekte prüfen, nicht mehr benötigte löschen und die Replikation \
                     (repadmin /showrepl, /replsummary) kontrollieren.",
    references: &[REF_CONFLICT],
};

fn is_conflict(dn: &str, sam: &str) -> bool {
    let d = dn.to_ascii_lowercase();
    d.contains("\\0acnf:") || d.contains("\ncnf:") || sam.to_ascii_lowercase().starts_with("$duplicate-")
}

impl Check for ConflictObjects {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_015
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // shortcut: doppelte sAMAccountName kann AD nicht speichern; nur CNF-/$duplicate-Marker, bei Bedarf Objekte außerhalb Konten/Gruppen ergänzen.
        let affected: Vec<AffectedObject> = ctx
            .snap
            .accounts
            .iter()
            .map(|a| (a.sam.as_str(), a.dn.as_str()))
            .chain(ctx.snap.groups.iter().map(|g| (g.sam.as_str(), g.dn.as_str())))
            .filter(|(sam, dn)| is_conflict(dn, sam))
            .map(|(sam, dn)| AffectedObject::new(sam, dn, "Replikationskonflikt / Duplikat"))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!("{} Objekte mit Replikationskonflikt-Marker (CNF / $duplicate-).", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-016

pub struct NoAesKeys;

static HYG_016: CheckMeta = CheckMeta {
    id: "HYG-016",
    title: "Konten ohne AES-Kerberos-Schlüssel",
    category: Category::AccountHygiene,
    rationale: "AES-Schlüssel entstehen erst, wenn ein Kennwort gesetzt wird, nachdem die \
                Domäne einen DC ab Windows Server 2008 hat. Konten mit älterem Kennwort besitzen \
                nur RC4-Schlüssel; Tickets lassen sich schneller knacken, und mit der \
                RC4-Abschaltung scheitert ihre Authentifizierung.",
    recommendation: "Kennwörter der betroffenen Konten einmal neu setzen (Dienstkonten mit \
                     Anwendungsbetreiber abstimmen). Danach AES unter msDS-SupportedEncryptionTypes \
                     aktivieren.",
    references: &[REF_AES],
};

impl Check for NoAesKeys {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_016
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        if ctx.snap.domain.functional_level.is_some_and(|l| l < 2) {
            return Outcome::NotApplicable("Domänenfunktionsebene unter Windows Server 2008.".into());
        }
        // RID 521 (Read-only Domain Controllers) entsteht mit dem ersten 2008-DC und bleibt,
        // auch wenn alle damaligen DCs längst ersetzt sind.
        let rodc_group = ctx.snap.domain.sid.with_rid(521);
        let Some(first) = ctx.snap.groups.iter().find(|g| g.sid == rodc_group).and_then(|g| g.when_created) else {
            return Outcome::NotApplicable("Einführung des ersten 2008-DC nicht ermittelbar (älterer Snapshot).".into());
        };
        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            if !matches!(a.kind, AccountKind::User | AccountKind::Computer) || !a.is_enabled() {
                continue;
            }
            // pwdLastSet 0/leer = noch kein Kennwort gesetzt: nicht bewertbar.
            let Some(pwd) = a.pwd_last_set else { continue };
            if pwd >= first {
                continue;
            }
            let mut detail = format!("Kennwort von vor Einführung des ersten 2008-DC ({} Tage alt)", ctx.age_days(pwd));
            if ctx.is_privileged(i) {
                severity = Severity::Medium;
                detail.push_str("; PRIVILEGIERT");
            }
            affected.push(AffectedObject::account(a, detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} aktivierte Konten besitzen vermutlich keine AES-Kerberos-Schlüssel.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-017

pub struct SidHistoryAuditGroup;

static HYG_017: CheckMeta = CheckMeta {
    id: "HYG-017",
    title: "SID-History-Überwachungsgruppe (<NetBIOS>$$$) vorhanden",
    category: Category::AccountHygiene,
    rationale: "Die Gruppe <NetBIOS>$$$ wird für die SID-History-Migration zwischen Domänen \
                angelegt (Quarantäne/Auditing). Bleibt sie bestehen, wurde eine Migration nicht \
                abgeschlossen oder aufgeräumt; die Domäne ist ggf. noch für SID-History-Angriffe \
                offen.",
    recommendation: "Prüfen, ob eine Migration noch läuft. Andernfalls die Gruppe löschen und \
                     sIDHistory-Einträge (HYG-007) bereinigen.",
    references: &[REF_SIDHIST],
};

impl Check for SidHistoryAuditGroup {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_017
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(nb) = ctx.snap.domain.netbios_name.as_deref() else {
            return Outcome::NotApplicable("NetBIOS-Name der Domäne unbekannt.".into());
        };
        let want = format!("{nb}$$$");
        let affected: Vec<AffectedObject> = ctx
            .snap
            .groups
            .iter()
            .filter(|g| g.sam.eq_ignore_ascii_case(&want))
            .map(|g| AffectedObject::new(g.sam.clone(), g.dn.clone(), format!("{} Mitglieder", g.members.len())))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!("Gruppe {want} vorhanden (SID-History-Migration möglicherweise nicht abgeschlossen)."),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-021

pub struct InactiveDcs;

static DOM_021: CheckMeta = CheckMeta {
    id: "DOM-021",
    title: "Inaktive Domain Controller",
    category: Category::DomainConfiguration,
    rationale: "Ein DC meldet sich ständig an der Domäne an. Ohne Anmeldung seit über 45 Tagen \
                ist er vermutlich abgeschaltet oder verwaist; sein Konto mit hohen Rechten kann \
                unbemerkt übernommen oder missbraucht werden.",
    recommendation: "Nicht mehr vorhandene DCs herabstufen oder per Metadatenbereinigung \
                     entfernen; bestehende DCs auf Replikation und Erreichbarkeit prüfen.",
    references: &[REF_DC_PWD],
};

impl Check for InactiveDcs {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_021
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<AffectedObject> = real_dcs(ctx)
            .filter(|a| a.is_enabled())
            .filter_map(|a| {
                let detail = match a.last_logon_timestamp {
                    Some(t) if ctx.age_days(t) > DC_INACTIVE_DAYS => {
                        format!("letzte Anmeldung vor {} Tagen", ctx.age_days(t))
                    }
                    Some(_) => return None,
                    None if a.when_created.is_some_and(|c| ctx.age_days(c) <= DC_INACTIVE_DAYS) => return None,
                    None => "keine Anmeldung verzeichnet".to_owned(),
                };
                Some(AffectedObject::account(a, detail))
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!("{} Domain Controller ohne Anmeldung seit über {DC_INACTIVE_DAYS} Tagen.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-022

pub struct TooFewDcs;

static DOM_022: CheckMeta = CheckMeta {
    id: "DOM-022",
    title: "Nur ein Domain Controller",
    category: Category::DomainConfiguration,
    rationale: "Mit einem einzigen DC fällt bei Ausfall oder Kompromittierung die gesamte \
                Authentifizierung aus; eine Wiederherstellung ohne zweiten DC ist nur aus der \
                Sicherung möglich.",
    recommendation: "Mindestens einen zweiten DC (idealerweise an anderem Standort/Host) \
                     bereitstellen und regelmäßig sichern.",
    references: &[REF_DC_PLAN],
};

impl Check for TooFewDcs {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_022
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let dcs: Vec<&Account> = real_dcs(ctx).collect();
        match dcs.len() {
            0 => Outcome::NotApplicable("Keine DC-Konten gelesen.".into()),
            1 => Outcome::Finding {
                severity: Severity::Low,
                summary: "Die Domäne hat nur einen Domain Controller.".into(),
                affected: vec![AffectedObject::account(dcs[0], "einziger DC")],
            },
            _ => Outcome::Pass,
        }
    }
}

// ---------------------------------------------------------------- DOM-023

pub struct InconsistentDcObjects;

static DOM_023: CheckMeta = CheckMeta {
    id: "DOM-023",
    title: "Inkonsistente Domain-Controller-Objekte",
    category: Category::DomainConfiguration,
    rationale: "DC-Konten haben feste userAccountControl-Werte (RWDC: SERVER_TRUST + \
                TRUSTED_FOR_DELEGATION; RODC: WORKSTATION_TRUST + PARTIAL_SECRETS) und liegen in \
                OU=Domain Controllers, damit die DC-Richtlinien greifen. Abweichungen deuten auf \
                manuelle Eingriffe, fehlerhafte Heraufstufung oder getarnte Konten hin. Die \
                primäre Gruppe prüft PRIV-006.",
    recommendation: "DC-Objekt in OU=Domain Controllers verschieben und die Kontoflags \
                     korrigieren bzw. den DC neu heraufstufen; unerklärliche Fälle als \
                     Sicherheitsvorfall behandeln.",
    references: &[REF_DC_PLAN],
};

impl Check for InconsistentDcObjects {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_023
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let ou_suffix = format!(",ou=domain controllers,{}", ctx.snap.domain.dn.to_ascii_lowercase());
        let mut affected = Vec::new();
        for a in ctx.snap.accounts.iter().filter(|a| a.is_domain_controller()) {
            let mut problems = Vec::new();
            let server = a.has_flag(uac::SERVER_TRUST_ACCOUNT);
            let partial = a.has_flag(uac::PARTIAL_SECRETS_ACCOUNT);
            if server && partial {
                problems.push("SERVER_TRUST und PARTIAL_SECRETS gleichzeitig");
            } else if server && !a.has_flag(uac::TRUSTED_FOR_DELEGATION) {
                problems.push("TRUSTED_FOR_DELEGATION fehlt");
            } else if partial && !a.has_flag(uac::WORKSTATION_TRUST_ACCOUNT) {
                problems.push("RODC ohne WORKSTATION_TRUST");
            }
            if !a.dn.to_ascii_lowercase().ends_with(&ou_suffix) {
                problems.push("liegt nicht direkt in OU=Domain Controllers");
            }
            if !problems.is_empty() {
                affected.push(AffectedObject::account(a, problems.join("; ")));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!("{} Domain-Controller-Objekte weichen vom erwarteten Zustand ab.", affected.len()),
            affected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::Group;
    use crate::model::Snapshot;

    fn run(c: &dyn Check, snap: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        c.run(&Context::new(snap, &t))
    }

    fn dc(name: &str, rid: u32) -> Account {
        let mut a = computer(name, rid);
        a.uac = uac::SERVER_TRUST_ACCOUNT | uac::TRUSTED_FOR_DELEGATION;
        a.dn = format!("CN={name},OU=Domain Controllers,{DOMAIN_DN}");
        a.operating_system_version = Some("10.0 (17763)".into());
        a.when_created = Some(days_ago(2000));
        a
    }

    #[test]
    fn stale_computer_password() {
        let mut snap = base();
        let mut ok = computer("OK", 3000);
        ok.pwd_last_set = Some(days_ago(20));
        let mut warn = computer("WARN", 3001);
        warn.pwd_last_set = Some(days_ago(80));
        warn.last_logon_timestamp = Some(days_ago(5));
        let mut bad = computer("BAD", 3002);
        bad.pwd_last_set = Some(days_ago(400));
        let mut inactive = computer("OLD", 3003);
        inactive.pwd_last_set = Some(days_ago(900));
        inactive.last_logon_timestamp = Some(days_ago(300));
        snap.accounts.extend([ok.clone(), warn, inactive]);
        let Outcome::Finding { severity, affected, .. } = run(&StaleComputerPassword, &snap) else {
            panic!("Befund erwartet")
        };
        assert_eq!(severity, Severity::Low);
        assert_eq!(affected.len(), 1);
        snap.accounts.push(bad);
        let Outcome::Finding { severity, affected, .. } = run(&StaleComputerPassword, &snap) else {
            panic!("Befund erwartet")
        };
        assert_eq!(severity, Severity::Medium);
        assert_eq!(affected.len(), 2);
        // DC wird nicht gemeldet (DOM-011).
        let mut d = dc("DC1", 1000);
        d.pwd_last_set = Some(days_ago(300));
        snap.accounts.retain(|a| a.sam != "BAD$" && a.sam != "WARN$");
        snap.accounts.push(d);
        assert_eq!(run(&StaleComputerPassword, &snap), Outcome::Pass);
    }

    #[test]
    fn conflict_objects() {
        let mut snap = base();
        assert_eq!(run(&ConflictObjects, &snap), Outcome::Pass);
        let mut c = user("dup", 3000);
        c.dn = format!("CN=dup\\0ACNF:1234,CN=Users,{DOMAIN_DN}");
        let mut d = user("$duplicate-1", 3001);
        d.dn = format!("CN=x,CN=Users,{DOMAIN_DN}");
        snap.accounts.extend([c, d]);
        let Outcome::Finding { affected, .. } = run(&ConflictObjects, &snap) else { panic!("Befund erwartet") };
        assert_eq!(affected.len(), 2);
    }

    #[test]
    fn no_aes_keys() {
        let mut snap = base();
        assert!(matches!(run(&NoAesKeys, &snap), Outcome::NotApplicable(_)));
        snap.accounts.push(dc("DC1", 1000));
        // A replaced DC alone says nothing about AES keys.
        assert!(matches!(run(&NoAesKeys, &snap), Outcome::NotApplicable(_)));
        let mut rodcs = group("RODCs", dom_sid().with_rid(521), &[]);
        rodcs.when_created = Some(days_ago(2000));
        snap.groups.retain(|g| g.sid != rodcs.sid);
        snap.groups.push(rodcs);
        let mut old = user("old", 3000);
        old.pwd_last_set = Some(days_ago(2500));
        snap.accounts.push(old);
        let Outcome::Finding { severity, affected, .. } = run(&NoAesKeys, &snap) else {
            panic!("Befund erwartet")
        };
        assert_eq!(severity, Severity::Low);
        assert_eq!(affected.len(), 1);
        snap.domain.functional_level = Some(0);
        assert!(matches!(run(&NoAesKeys, &snap), Outcome::NotApplicable(_)));
    }

    #[test]
    fn sid_history_group() {
        let mut snap = base();
        assert_eq!(run(&SidHistoryAuditGroup, &snap), Outcome::Pass);
        let g: Group = group("CORP$$$", dom_sid().with_rid(3100), &[]);
        snap.groups.push(g);
        assert!(matches!(run(&SidHistoryAuditGroup, &snap), Outcome::Finding { .. }));
        snap.domain.netbios_name = None;
        assert!(matches!(run(&SidHistoryAuditGroup, &snap), Outcome::NotApplicable(_)));
    }

    #[test]
    fn dc_inactive_and_count() {
        let mut snap = base();
        assert!(matches!(run(&TooFewDcs, &snap), Outcome::NotApplicable(_)));
        snap.accounts.push(dc("DC1", 1000));
        assert!(matches!(run(&TooFewDcs, &snap), Outcome::Finding { severity: Severity::Low, .. }));
        assert_eq!(run(&InactiveDcs, &snap), Outcome::Pass);
        let mut d2 = dc("DC2", 1001);
        d2.last_logon_timestamp = Some(days_ago(100));
        let mut fake = dc("AzureADKerberos", 1002);
        fake.sam = "AzureADKerberos$".into();
        fake.uac = uac::PARTIAL_SECRETS_ACCOUNT | uac::WORKSTATION_TRUST_ACCOUNT;
        fake.last_logon_timestamp = Some(days_ago(400));
        snap.accounts.extend([d2, fake]);
        assert_eq!(run(&TooFewDcs, &snap), Outcome::Pass);
        // A full DC that only borrows the name is not exempt.
        let mut impostor = dc("AzureADKerberos01", 1003);
        impostor.last_logon_timestamp = Some(days_ago(400));
        assert!(!is_entra_fake_dc(&impostor));
        let Outcome::Finding { affected, .. } = run(&InactiveDcs, &snap) else { panic!("Befund erwartet") };
        assert_eq!(affected.len(), 1);
        assert_eq!(affected[0].name, "DC2$");
    }

    #[test]
    fn inconsistent_dc_objects() {
        let mut snap = base();
        snap.accounts.push(dc("DC1", 1000));
        assert_eq!(run(&InconsistentDcObjects, &snap), Outcome::Pass);
        let mut moved = dc("DC2", 1001);
        moved.dn = format!("CN=DC2,CN=Computers,{DOMAIN_DN}");
        let mut nodeleg = dc("DC3", 1002);
        nodeleg.uac = uac::SERVER_TRUST_ACCOUNT;
        snap.accounts.extend([moved, nodeleg]);
        let Outcome::Finding { affected, .. } = run(&InconsistentDcObjects, &snap) else {
            panic!("Befund erwartet")
        };
        assert_eq!(affected.len(), 2);
    }
}
