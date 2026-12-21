//! Category "Konto-Hygiene" (M3 part).

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity, pwd_age_text};
use crate::model::flags::uac;
use crate::model::sid::well_known as wk;
use crate::model::time::days_from_civil;
use crate::model::{Account, AccountKind, Sid};

const REF_UAC: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties";
const REF_STALE: &str = "https://learn.microsoft.com/de-de/services-hub/unified/health/remediation-steps-ad/regularly-check-for-and-remove-inactive-user-accounts-in-active-directory";
const REF_LIFECYCLE: &str = "https://learn.microsoft.com/de-de/lifecycle/products/";
const REF_SID_FILTER: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/sid-history-and-sid-filtering";

// ---------------------------------------------------------------- HYG-002

pub struct ReversibleEncryption;

static HYG_002: CheckMeta = CheckMeta {
    id: "HYG-002",
    title: "Konten mit umkehrbar verschlüsseltem Kennwort",
    category: Category::AccountHygiene,
    rationale: "Mit ENCRYPTED_TEXT_PWD_ALLOWED speichert AD das Kennwort beim nächsten Wechsel \
                umkehrbar verschlüsselt. Wer Zugriff auf die AD-Datenbank oder DCSync-Rechte hat, \
                erhält das Klartextkennwort.",
    recommendation: "Flag entfernen und anschließend das Kennwort ändern lassen (erst dann wird \
                     der umkehrbare Wert gelöscht). Anwendungen, die das brauchen (CHAP, Digest), \
                     ablösen.",
    references: &[REF_UAC],
};

impl Check for ReversibleEncryption {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_002
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<_> = ctx
            .accounts()
            .filter(|(_, a)| a.is_enabled() && a.has_flag(uac::ENCRYPTED_TEXT_PWD_ALLOWED))
            .map(|(_, a)| AffectedObject::account(a, pwd_age_text(ctx, a)))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::High,
            summary: format!(
                "{} aktivierte Konten erlauben umkehrbare Kennwortspeicherung.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-003

pub struct PasswordNeverExpires;

static HYG_003: CheckMeta = CheckMeta {
    id: "HYG-003",
    title: "Nicht privilegierte Benutzer mit nie ablaufendem Kennwort",
    category: Category::AccountHygiene,
    rationale: "Nie ablaufende Kennwörter sind typisch für Dienst- und Funktionskonten. Sie werden \
                selten geändert, stehen oft in Skripten oder Konfigurationsdateien und bleiben \
                nach Personalwechseln gültig. Privilegierte Konten werden in PRIV-003 bewertet.",
    recommendation: "Für Dienste gMSA verwenden. Für verbleibende Konten Verantwortliche \
                     festlegen und lange zufällige Kennwörter mit definiertem Wechselprozess \
                     nutzen; bei Benutzerkonten das Flag entfernen.",
    references: &[REF_UAC],
};

impl Check for PasswordNeverExpires {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_003
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<_> = ctx
            .accounts()
            .filter(|(i, a)| {
                a.kind == AccountKind::User
                    && a.is_enabled()
                    && a.has_flag(uac::DONT_EXPIRE_PASSWORD)
                    && !ctx.is_privileged(*i)
            })
            .map(|(_, a)| AffectedObject::account(a, pwd_age_text(ctx, a)))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!(
                "{} aktivierte, nicht privilegierte Benutzerkonten mit „Kennwort läuft nie ab“.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-004/005

/// Days since last activity, or None if inactive cannot be decided as "never".
/// Computers also count a machine password change as activity.
fn last_activity(a: &Account) -> Option<i64> {
    match a.kind {
        AccountKind::Computer => a.last_logon_timestamp.max(a.pwd_last_set),
        _ => a.last_logon_timestamp,
    }
}

/// Some(detail) if the account is inactive.
pub(super) fn inactive_detail(ctx: &Context<'_>, a: &Account, limit: i64) -> Option<String> {
    match last_activity(a) {
        Some(t) => {
            let d = ctx.age_days(t);
            (d > limit).then(|| format!("letzte Aktivität vor {d} Tagen"))
        }
        None => {
            // Never logged on: only count it once it is older than the limit.
            let created = a.when_created.map(|c| ctx.age_days(c));
            created.is_none_or(|d| d > limit).then(|| match created {
                Some(d) => format!("nie angemeldet, angelegt vor {d} Tagen"),
                None => "nie angemeldet".to_owned(),
            })
        }
    }
}

pub(super) fn inactive_limit(ctx: &Context<'_>) -> i64 {
    i64::from(ctx.thresholds.inactive_days) + i64::from(ctx.thresholds.replication_slack_days)
}

pub struct InactiveUsers;

static HYG_004: CheckMeta = CheckMeta {
    id: "HYG-004",
    title: "Inaktive aktivierte Benutzerkonten",
    category: Category::AccountHygiene,
    rationale: "Nicht genutzte, aber aktivierte Konten fallen bei Missbrauch nicht auf und haben \
                oft alte Kennwörter. Ausgeschiedene Mitarbeitende oder Testkonten behalten so \
                ihren Zugang.",
    recommendation: "Inaktive Konten deaktivieren, in eine Quarantäne-OU verschieben und nach \
                     Frist löschen. Prozess für Austritte und Testkonten etablieren.",
    references: &[REF_STALE],
};

impl Check for InactiveUsers {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_004
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let limit = inactive_limit(ctx);
        let mut severity = Severity::Low;
        let mut total = 0usize;
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            if a.kind != AccountKind::User || !a.is_enabled() {
                continue;
            }
            total += 1;
            if let Some(mut detail) = inactive_detail(ctx, a, limit) {
                if ctx.is_privileged(i) {
                    severity = Severity::Medium;
                    detail = format!("PRIVILEGIERT; {detail}");
                }
                affected.push(AffectedObject::account(a, detail));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        if affected.len() * 10 > total {
            severity = Severity::Medium;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} von {total} aktivierten Benutzerkonten ohne Anmeldung seit mehr als {} Tagen \
                 (Schwelle {} + {} Tage Replikationsverzögerung lastLogonTimestamp).",
                affected.len(),
                limit,
                ctx.thresholds.inactive_days,
                ctx.thresholds.replication_slack_days
            ),
            affected,
        }
    }
}

pub struct InactiveComputers;

static HYG_005: CheckMeta = CheckMeta {
    id: "HYG-005",
    title: "Inaktive aktivierte Computerkonten",
    category: Category::AccountHygiene,
    rationale: "Verwaiste Computerobjekte verfälschen Inventar und Patch-Statistiken. Ihre \
                Kennwörter werden nicht mehr gewechselt, und sie können für Angriffe (z. B. als \
                Delegations- oder RBCD-Ziel) missbraucht werden.",
    recommendation: "Inaktive Computerkonten deaktivieren und nach Frist löschen; vorher mit \
                     CMDB/Inventar abgleichen.",
    references: &[REF_STALE],
};

impl Check for InactiveComputers {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_005
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let limit = inactive_limit(ctx);
        let mut total = 0usize;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            if a.kind != AccountKind::Computer || !a.is_enabled() || a.is_entra_sso() {
                continue;
            }
            total += 1;
            if let Some(mut detail) = inactive_detail(ctx, a, limit) {
                if a.is_domain_controller() {
                    detail = format!("DOMAIN CONTROLLER; {detail}");
                }
                if let Some(os) = &a.operating_system {
                    detail.push_str(&format!("; {os}"));
                }
                affected.push(AffectedObject::account(a, detail));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        let severity = if affected.len() * 10 > total {
            Severity::Medium
        } else {
            Severity::Low
        };
        Outcome::Finding {
            severity,
            summary: format!(
                "{} von {total} aktivierten Computerkonten ohne Aktivität seit mehr als {limit} Tagen.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-006

pub struct UnsupportedOperatingSystems;

static HYG_006: CheckMeta = CheckMeta {
    id: "HYG-006",
    title: "Computer mit nicht mehr unterstütztem Betriebssystem",
    category: Category::AccountHygiene,
    rationale: "Betriebssysteme ohne Sicherheitsupdates enthalten bekannte, ausnutzbare \
                Schwachstellen und erzwingen oft unsichere Protokolle (SMBv1, NTLMv1, RC4).",
    recommendation: "Systeme aktualisieren oder ersetzen. Bis dahin isolieren (eigenes Netzsegment, \
                     keine Anmeldung privilegierter Konten) bzw. ESU-Verträge prüfen. Inaktive \
                     Objekte löschen.",
    references: &[REF_LIFECYCLE],
};

/// (pattern in lowercase operatingSystem, end of extended support (y, m, d)).
/// Source: Microsoft Lifecycle. Windows 10 LTSC/LTSB variants are excluded
/// because their dates differ per release.
const OS_EOS: &[(&str, (i64, u32, u32))] = &[
    ("windows 2000", (2010, 7, 13)),
    ("windows xp", (2014, 4, 8)),
    ("windows vista", (2017, 4, 11)),
    ("windows 7", (2020, 1, 14)),
    ("windows 8", (2023, 1, 10)),
    ("server 2003", (2015, 7, 14)),
    ("server 2008", (2020, 1, 14)),
    ("server 2012", (2023, 10, 10)),
    ("windows 10", (2025, 10, 14)),
    ("server 2016", (2027, 1, 12)),
];

/// End-of-support Unix time for an operatingSystem string, if known.
fn os_end_of_support(os: &str) -> Option<i64> {
    let os = os.to_ascii_lowercase();
    if os.contains("windows 10") && (os.contains("ltsc") || os.contains("ltsb")) {
        return None;
    }
    OS_EOS
        .iter()
        .find(|(p, _)| os.contains(p))
        .map(|(_, (y, m, d))| days_from_civil(*y, *m, *d) * 86_400)
}

impl Check for UnsupportedOperatingSystems {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_006
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let now = ctx.snap.collected_at;
        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            if a.kind != AccountKind::Computer || !a.is_enabled() {
                continue;
            }
            let Some(os) = &a.operating_system else {
                continue;
            };
            let Some(eos) = os_end_of_support(os) else {
                continue;
            };
            let days = (eos - now).div_euclid(86_400);
            let (sev, text) = if days > 180 {
                continue;
            } else if days > 0 {
                (Severity::Low, format!("Support endet in {days} Tagen"))
            } else if os.to_ascii_lowercase().contains("windows 10") {
                // ESU available until 2026/2028 depending on edition.
                (Severity::Medium, format!("Support seit {} Tagen beendet (ESU prüfen)", -days))
            } else {
                (Severity::High, format!("Support seit {} Tagen beendet", -days))
            };
            severity = severity.min(sev);
            let dc = if a.is_domain_controller() { "DOMAIN CONTROLLER; " } else { "" };
            affected.push(AffectedObject::account(a, format!("{dc}{os}; {text}")));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} aktivierte Computer mit Betriebssystem ohne oder bald ohne Support.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-007

pub struct SidHistory;

static HYG_007: CheckMeta = CheckMeta {
    id: "HYG-007",
    title: "Konten mit sIDHistory",
    category: Category::AccountHygiene,
    rationale: "SIDs in sIDHistory gelten bei der Anmeldung wie eigene Gruppenmitgliedschaften. \
                Nach Migrationen vergessene Einträge vergeben unsichtbar Rechte; eine sIDHistory \
                mit privilegierten SIDs (z. B. Domain Admins) ist eine bekannte Persistenztechnik.",
    recommendation: "Nach abgeschlossener Migration sIDHistory bereinigen (vorher Rechte auf neue \
                     SIDs umstellen). Einträge mit SIDs der eigenen Domäne oder privilegierter \
                     Gruppen sofort untersuchen.",
    references: &[REF_SID_FILTER],
};

const PRIVILEGED_RIDS: &[u32] = &[
    wk::RID_ADMINISTRATOR,
    wk::RID_KRBTGT,
    wk::RID_DOMAIN_ADMINS,
    wk::RID_DOMAIN_CONTROLLERS,
    wk::RID_SCHEMA_ADMINS,
    wk::RID_ENTERPRISE_ADMINS,
    wk::RID_GROUP_POLICY_CREATOR_OWNERS,
    wk::RID_READONLY_DOMAIN_CONTROLLERS,
    wk::RID_KEY_ADMINS,
    wk::RID_ENTERPRISE_KEY_ADMINS,
];

impl Check for SidHistory {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_007
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let dom = &ctx.snap.domain.sid;
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            if a.sid_history.is_empty() {
                continue;
            }
            let mut notes = Vec::new();
            for s in &a.sid_history {
                // S-1-5-32-544 Administrators, 548–551 Account/Server/Print/Backup Operators
                let builtin_priv = s.is_in_domain(&Sid::new(5, &[32]))
                    && s.rid().is_some_and(|r| {
                        r == wk::BUILTIN_ADMINISTRATORS
                            || (wk::BUILTIN_ACCOUNT_OPERATORS..=wk::BUILTIN_BACKUP_OPERATORS)
                                .contains(&r)
                    });
                let rid_priv = s.rid().is_some_and(|r| PRIVILEGED_RIDS.contains(&r));
                if builtin_priv || rid_priv {
                    severity = Severity::Critical;
                    notes.push(format!("{s} (PRIVILEGIERTE SID)"));
                } else if s.is_in_domain(dom) {
                    severity = severity.min(Severity::High);
                    notes.push(format!("{s} (SID der eigenen Domäne)"));
                } else {
                    notes.push(s.to_string());
                }
            }
            let state = if a.is_enabled() { "" } else { "; deaktiviert" };
            affected.push(AffectedObject::account(a, format!("{}{state}", notes.join(", "))));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} Konten mit sIDHistory.", affected.len()),
            affected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::{Sid, Snapshot};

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

    #[test]
    fn reversible_and_never_expires() {
        let mut snap = base();
        assert_eq!(run(&ReversibleEncryption, &snap), Outcome::Pass);
        let mut r = user("chap", 4000);
        r.uac |= uac::ENCRYPTED_TEXT_PWD_ALLOWED | uac::DONT_EXPIRE_PASSWORD;
        snap.accounts.push(r);
        assert_eq!(sev(run(&ReversibleEncryption, &snap)).0, Severity::High);
        let (s, a) = sev(run(&PasswordNeverExpires, &snap));
        assert_eq!(s, Severity::Low);
        // Guest is disabled, Administrator has no PNE flag.
        assert_eq!(a.len(), 1);
    }

    #[test]
    fn inactive_users_respect_slack_and_creation() {
        let mut snap = base();
        let mut old = user("old", 4100);
        old.last_logon_timestamp = Some(days_ago(105)); // 90 + 14 = 104
        let mut borderline = user("borderline", 4101);
        borderline.last_logon_timestamp = Some(days_ago(100));
        let mut fresh_never = user("new_hire", 4102);
        fresh_never.last_logon_timestamp = None;
        fresh_never.when_created = Some(days_ago(5));
        let mut old_never = user("never", 4103);
        old_never.last_logon_timestamp = None;
        old_never.when_created = Some(days_ago(400));
        snap.accounts.extend([old, borderline, fresh_never, old_never]);
        let (s, a) = sev(run(&InactiveUsers, &snap));
        let names: Vec<_> = a.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(names, vec!["old", "never"]);
        // 2 of 5 enabled users → > 10 % → Medium
        assert_eq!(s, Severity::Medium);
    }

    #[test]
    fn inactive_computer_uses_password_change() {
        let mut snap = base();
        let mut c = computer("PC01", 4200);
        c.last_logon_timestamp = Some(days_ago(300));
        c.pwd_last_set = Some(days_ago(20));
        snap.accounts.push(c);
        assert_eq!(run(&InactiveComputers, &snap), Outcome::Pass);
        let mut c2 = computer("PC02", 4201);
        c2.last_logon_timestamp = Some(days_ago(300));
        c2.pwd_last_set = Some(days_ago(300));
        snap.accounts.push(c2);
        let (_, a) = sev(run(&InactiveComputers, &snap));
        assert_eq!(a[0].name, "PC02$");
    }

    #[test]
    fn os_support() {
        assert!(os_end_of_support("Windows Server 2012 R2 Standard").is_some());
        assert!(os_end_of_support("Windows 10 Enterprise LTSC").is_none());
        assert!(os_end_of_support("Windows Server 2022 Datacenter").is_none());
        assert!(os_end_of_support("Windows 11 Pro").is_none());

        let mut snap = base();
        for (rid, (name, os)) in [
            ("S2012", "Windows Server 2012 R2 Standard"),
            ("W10", "Windows 10 Pro"),
            ("S2016", "Windows Server 2016 Standard"),
            ("S2022", "Windows Server 2022 Standard"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut c = computer(name, 4300 + u32::try_from(rid).unwrap());
            c.operating_system = Some(os.into());
            snap.accounts.push(c);
        }
        // NOW = 2025-12-17: 2012 → High, W10 → Medium (ESU), 2016 still > 180 days.
        let (s, a) = sev(run(&UnsupportedOperatingSystems, &snap));
        assert_eq!(s, Severity::High);
        let names: Vec<_> = a.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(names, vec!["S2012$", "W10$"]);
        assert!(a[1].detail.contains("ESU"));

        // Collected 2026-12-17: Server 2016 ends in 26 days → listed as Low.
        snap.collected_at = days_from_civil(2026, 12, 17) * 86_400;
        let (_, a) = sev(run(&UnsupportedOperatingSystems, &snap));
        assert!(a.iter().any(|o| o.name == "S2016$" && o.detail.contains("endet in 26 Tagen")));
    }

    #[test]
    fn sid_history_privileged_is_critical() {
        let mut snap = base();
        assert_eq!(run(&SidHistory, &snap), Outcome::Pass);
        let mut m = user("migrated", 4400);
        m.sid_history = vec!["S-1-5-21-7-8-9-1234".parse::<Sid>().unwrap()];
        snap.accounts.push(m);
        assert_eq!(sev(run(&SidHistory, &snap)).0, Severity::Medium);
        let mut evil = user("evil", 4401);
        evil.sid_history = vec![dom_sid().with_rid(wk::RID_DOMAIN_ADMINS)];
        snap.accounts.push(evil);
        let (s, a) = sev(run(&SidHistory, &snap));
        assert_eq!(s, Severity::Critical);
        assert!(a[1].detail.contains("PRIVILEGIERTE SID"));
    }
}
