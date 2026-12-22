//! Category "Privilegierte Konten".

use super::context::PrivGroup;
use super::{
    AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity, pwd_age_text,
};
use crate::model::AccountKind;
use crate::model::flags::uac;

const REF_PRIV_GROUPS: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory";
const REF_PROTECTED_ACCOUNTS: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory";
const REF_PROTECTED_USERS: &str = "https://learn.microsoft.com/de-de/windows-server/security/credentials-protection-and-management/protected-users-security-group";
const REF_SECURING_DA: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/appendix-f--securing-domain-admins-groups-in-active-directory";
const REF_KRBTGT: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password";

// ---------------------------------------------------------------- PRIV-001

pub struct PrivilegedGroupMembers;

static PRIV_001: CheckMeta = CheckMeta {
    id: "PRIV-001",
    title: "Mitglieder privilegierter Gruppen",
    category: Category::PrivilegedAccounts,
    rationale: "Mitglieder dieser Gruppen kontrollieren direkt oder indirekt die gesamte Domäne \
                (Tier 0). Jedes zusätzliche Konto vergrößert die Angriffsfläche. Operator-Gruppen \
                und Schema Admins sollten im Normalbetrieb leer sein; DnsAdmins und Group Policy \
                Creator Owners ermöglichen bekannte Eskalationspfade zum Domänenadministrator.",
    recommendation: "Mitgliedschaften auf das Nötigste reduzieren und regelmäßig rezertifizieren. \
                     Account/Server/Print/Backup Operators und Schema Admins leeren (Schema Admins \
                     nur temporär für Schemaänderungen befüllen). Für Administration eigene, \
                     personalisierte Admin-Konten ohne Mail/Internet verwenden.",
    references: &[REF_PRIV_GROUPS, REF_SECURING_DA, "ANSSI: vuln1_privileged_members"],
};

impl Check for PrivilegedGroupMembers {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_001
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::Info;
        let mut parts = Vec::new();
        let mut affected = Vec::new();

        for pg in ctx.privileged_groups() {
            if pg.group.is_none() {
                if pg.kind.forest_root_only() && !ctx.snap.is_forest_root() {
                    parts.push(format!("{}: liegt in der Root-Domäne, nicht geprüft", pg.name));
                }
                continue;
            }
            let m = &pg.members;
            if m.accounts.is_empty() && m.foreign.is_empty() && m.unresolved.is_empty() {
                continue;
            }
            let enabled = m
                .accounts
                .iter()
                .filter(|&&i| ctx.snap.accounts.get(i).is_some_and(|a| a.is_enabled()))
                .count();
            parts.push(format!(
                "{}: {} Konten ({} aktiviert){}",
                pg.name,
                m.accounts.len(),
                enabled,
                if m.foreign.is_empty() && m.unresolved.is_empty() {
                    String::new()
                } else {
                    format!(", {} externe", m.foreign.len() + m.unresolved.len())
                }
            ));
            let group_sev = match pg.kind {
                PrivGroup::SchemaAdmins
                | PrivGroup::AccountOperators
                | PrivGroup::ServerOperators
                | PrivGroup::BackupOperators
                | PrivGroup::PrintOperators
                    if enabled > 0 =>
                {
                    Severity::Medium
                }
                PrivGroup::DomainAdmins if enabled > 10 => Severity::High,
                PrivGroup::DomainAdmins if enabled > 5 => Severity::Medium,
                _ => Severity::Info,
            };
            severity = severity.min(group_sev);
            for sid in &m.foreign {
                affected.push(AffectedObject::new(
                    sid.to_string(),
                    "",
                    format!("Fremd-/Well-known-SID in {}", pg.name),
                ));
            }
            for dn in &m.unresolved {
                affected.push(AffectedObject::new(
                    dn.clone(),
                    dn.clone(),
                    format!("in {}, nicht in dieser Domäne auflösbar", pg.name),
                ));
            }
        }

        for (i, a) in ctx.privileged_accounts() {
            let mut detail = format!("Gruppen: {}", ctx.privileged_groups_of(i).join(", "));
            if !a.is_enabled() {
                detail.push_str("; deaktiviert");
            }
            affected.push(AffectedObject::account(a, detail));
        }

        if affected.is_empty() {
            return Outcome::NotApplicable("Keine privilegierten Gruppen gefunden.".into());
        }
        Outcome::Finding {
            severity,
            summary: parts.join("; "),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-002

pub struct PrivilegedDelegationProtection;

static PRIV_002: CheckMeta = CheckMeta {
    id: "PRIV-002",
    title: "Privilegierte Konten ohne Protected Users bzw. ohne Delegationsschutz",
    category: Category::PrivilegedAccounts,
    rationale: "Ohne Mitgliedschaft in „Protected Users“ und ohne das Flag „Konto ist vertraulich \
                und kann nicht delegiert werden“ können Anmeldedaten privilegierter Konten an \
                Systeme mit Kerberos-Delegation weitergereicht, als NTLM-Hash oder mit RC4/DES \
                zwischengespeichert und anschließend wiederverwendet werden.",
    recommendation: "Alle personalisierten Admin-Konten in „Protected Users“ aufnehmen (vorher \
                     testen: kein NTLM, kein RC4/DES, keine Delegation, TGT 4 h) und das Flag \
                     „Konto ist vertraulich und kann nicht delegiert werden“ setzen. Dienstkonten \
                     nicht in Protected Users aufnehmen, sondern aus privilegierten Gruppen \
                     entfernen.",
    references: &[REF_PROTECTED_USERS, REF_SECURING_DA],
};

impl Check for PrivilegedDelegationProtection {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_002
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let pu_exists = ctx.protected_users_exists();
        let mut affected = Vec::new();
        for (i, a) in ctx.privileged_accounts() {
            if a.kind != AccountKind::User || !a.is_enabled() {
                continue;
            }
            let mut reasons = Vec::new();
            if !ctx.in_protected_users(i) {
                reasons.push(if pu_exists {
                    "nicht in Protected Users"
                } else {
                    "Gruppe Protected Users existiert nicht"
                });
            }
            if !a.has_flag(uac::NOT_DELEGATED) {
                reasons.push("nicht „vertraulich, kann nicht delegiert werden“");
            }
            if !reasons.is_empty() {
                affected.push(AffectedObject::account(a, reasons.join("; ")));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!(
                "{} aktivierte privilegierte Benutzerkonten ohne vollständigen Schutz.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-003

pub struct PrivilegedPasswordHygiene;

static PRIV_003: CheckMeta = CheckMeta {
    id: "PRIV-003",
    title: "Privilegierte Konten mit nie ablaufendem oder altem Kennwort",
    category: Category::PrivilegedAccounts,
    rationale: "Alte oder nie ablaufende Kennwörter privilegierter Konten bleiben nach einem \
                Abfluss (Phishing, Hash-Dump, Kennwort in Skripten) dauerhaft gültig. \
                Privilegierte Konten mit SPN werden separat in KRB-001 bewertet.",
    recommendation: "Kennwörter privilegierter Konten regelmäßig ändern, „Kennwort läuft nie ab“ \
                     entfernen und eine FGPP mit langer Mindestlänge (≥ 16 Zeichen) für Admins \
                     einsetzen. Dienstkonten durch gMSA ersetzen.",
    references: &[REF_SECURING_DA],
};

impl Check for PrivilegedPasswordHygiene {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_003
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let max_age = i64::from(ctx.thresholds.privileged_password_max_age_days);
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (_, a) in ctx.privileged_accounts() {
            if a.kind != AccountKind::User || !a.is_enabled() {
                continue;
            }
            let never_expires = a.has_flag(uac::DONT_EXPIRE_PASSWORD);
            let old = a.pwd_last_set.is_none_or(|t| ctx.age_days(t) > max_age);
            if !never_expires && !old {
                continue;
            }
            let mut reasons = Vec::new();
            if never_expires {
                reasons.push("Kennwort läuft nie ab".to_owned());
            }
            if old {
                reasons.push(pwd_age_text(ctx, a));
            }
            if never_expires && old {
                severity = Severity::High;
            }
            affected.push(AffectedObject::account(a, reasons.join("; ")));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} aktivierte privilegierte Konten mit nie ablaufendem Kennwort oder Kennwort \
                 älter als {max_age} Tage.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-004

pub struct OrphanedAdminCount;

static PRIV_004: CheckMeta = CheckMeta {
    id: "PRIV-004",
    title: "Verwaiste adminCount=1-Objekte",
    category: Category::PrivilegedAccounts,
    rationale: "SDProp setzt adminCount=1 und deaktiviert die ACL-Vererbung, sobald ein Objekt \
                Mitglied einer geschützten Gruppe wird. Nach dem Entfernen aus der Gruppe bleibt \
                beides bestehen: Das Objekt erhält keine OU-Delegationen mehr und deutet auf \
                frühere Admin-Rechte hin (Kandidat für Rückstände wie alte Kennwörter oder SPNs).",
    recommendation: "Für betroffene Objekte adminCount löschen und die Vererbung wieder \
                     aktivieren (Erweitert → Vererbung aktivieren). Prüfen, ob das Konto noch \
                     benötigt wird.",
    references: &[REF_PROTECTED_ACCOUNTS],
};

impl Check for OrphanedAdminCount {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_004
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            if a.admin_count && !ctx.is_sdprop_protected_account(i) {
                let state = if a.is_enabled() { "aktiviert" } else { "deaktiviert" };
                affected.push(AffectedObject::account(
                    a,
                    format!("adminCount=1, in keiner geschützten Gruppe; {state}"),
                ));
            }
        }
        for (gi, g) in ctx.snap.groups.iter().enumerate() {
            if g.admin_count && !ctx.is_sdprop_protected_group(gi) {
                affected.push(AffectedObject::new(
                    g.sam.clone(),
                    g.dn.clone(),
                    "Gruppe: adminCount=1, nicht (mehr) in geschützter Gruppe",
                ));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        let mut summary = format!("{} Objekte mit verwaistem adminCount=1.", affected.len());
        if !ctx.snap.is_forest_root() && ctx.snap.forest.root_domain_sid.is_none() {
            summary.push_str(
                " Hinweis: Child-Domäne – Mitglieder von Enterprise/Schema Admins der Root-Domäne \
                 können hier fälschlich als verwaist erscheinen.",
            );
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary,
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-005

pub struct KrbtgtPasswordAge;

static PRIV_005: CheckMeta = CheckMeta {
    id: "PRIV-005",
    title: "Alter des krbtgt-Kennworts",
    category: Category::PrivilegedAccounts,
    rationale: "Mit dem Schlüssel des krbtgt-Kontos lassen sich beliebige Kerberos-Tickets \
                fälschen (Golden Ticket). Wurde der Schlüssel jemals kompromittiert (z. B. durch \
                ein NTDS.dit-Backup oder DCSync), bleibt die Domäne bis zum zweimaligen \
                Kennwortwechsel angreifbar.",
    recommendation: "krbtgt-Kennwort einmal im Jahr zweimal zurücksetzen, mit \
                     mindestens 10 Stunden Abstand bzw. nach vollständiger Replikation (Microsoft-\
                     Skript New-KrbtgtKeys.ps1). Gilt auch für RODC-Konten krbtgt_<Nummer>.",
    references: &[REF_KRBTGT, "ANSSI: vuln1_krbtgt"],
};

impl Check for KrbtgtPasswordAge {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_005
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let max_age = i64::from(ctx.thresholds.krbtgt_password_max_age_days);
        let mut found = false;
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            let is_krbtgt = a.rid() == Some(crate::model::sid::well_known::RID_KRBTGT)
                || a.sam.to_ascii_lowercase().starts_with("krbtgt_");
            if !is_krbtgt {
                continue;
            }
            found = true;
            let age = a.pwd_last_set.map(|t| ctx.age_days(t));
            if age.is_some_and(|d| d <= max_age) {
                continue;
            }
            if age.is_none_or(|d| d > 2 * max_age) {
                severity = Severity::High;
            }
            affected.push(AffectedObject::account(a, pwd_age_text(ctx, a)));
        }
        if !found {
            return Outcome::NotApplicable("Kein krbtgt-Konto im Snapshot.".into());
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} krbtgt-Konten mit Kennwort älter als {max_age} Tage.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-009

pub struct RecentPrivileged;

/// Accounts younger than this that already hold privileges are worth a look.
const RECENT_PRIVILEGED_DAYS: i64 = 30;

static PRIV_009: CheckMeta = CheckMeta {
    id: "PRIV-009",
    title: "Kürzlich angelegte privilegierte Konten",
    category: Category::PrivilegedAccounts,
    rationale: "Angreifer legen nach der Übernahme gern ein neues Konto an und nehmen es in eine \
                privilegierte Gruppe auf. Ein privilegiertes Konto, das erst wenige Tage alt \
                ist, sollte sich einem dokumentierten Vorgang zuordnen lassen.",
    recommendation: "Jedes gemeldete Konto mit dem zugehörigen Änderungsauftrag abgleichen. \
                     Ohne Nachweis als Sicherheitsvorfall behandeln: Konto sperren, Anlage und \
                     Gruppenänderung in den DC-Ereignisprotokollen (4720, 4728, 4732) verfolgen.",
    references: &[REF_PRIV_GROUPS],
};

impl Check for RecentPrivileged {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_009
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<_> = ctx
            .privileged_accounts()
            .filter(|(_, a)| a.is_enabled())
            .filter_map(|(i, a)| {
                let d = ctx.age_days(a.when_created?);
                (d <= RECENT_PRIVILEGED_DAYS)
                    .then(|| AffectedObject::account(a, format!("angelegt vor {d} Tagen; Gruppen: {}", ctx.privileged_groups_of(i).join(", "))))
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!("{} privilegierte Konten wurden in den letzten {RECENT_PRIVILEGED_DAYS} Tagen angelegt.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-010

pub struct DisabledPrivileged;

static PRIV_010: CheckMeta = CheckMeta {
    id: "PRIV-010",
    title: "Deaktivierte Konten in privilegierten Gruppen",
    category: Category::PrivilegedAccounts,
    rationale: "Deaktivierte Konten in privilegierten Gruppen sind meist Altlasten. Wer die \
                Berechtigung zum Aktivieren eines Kontos hat, erhält damit sofort Tier-0-Rechte.",
    recommendation: "Konten aus den privilegierten Gruppen entfernen. Werden sie nicht mehr \
                     gebraucht, löschen.",
    references: &[REF_PRIV_GROUPS],
};

impl Check for DisabledPrivileged {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_010
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<_> = ctx
            .privileged_accounts()
            .filter(|(_, a)| !a.is_enabled())
            .map(|(i, a)| AffectedObject::account(a, format!("deaktiviert; Gruppen: {}", ctx.privileged_groups_of(i).join(", "))))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!("{} deaktivierte Konten sind Mitglied privilegierter Gruppen.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-011

pub struct PrivilegedAccountCount;

static PRIV_011: CheckMeta = CheckMeta {
    id: "PRIV-011",
    title: "Zu viele aktive Konten in privilegierten Gruppen",
    category: Category::PrivilegedAccounts,
    rationale: "Jedes aktive Konto mit Tier-0-Rechten ist ein Angriffsziel (Phishing, Kennwort-\
                diebstahl, Pass-the-Hash). Sehr große Zahlen privilegierter Konten deuten auf \
                ausgeuferte Rechtevergabe hin und sind kaum noch zu überwachen.",
    recommendation: "Mitgliedschaften in privilegierten Gruppen inventarisieren und auf das \
                     Nötigste reduzieren; Administrationsaufgaben über delegierte Rechte \
                     (Least Privilege) statt über Domänenadministratoren abbilden, nicht mehr \
                     benötigte Konten entfernen.",
    references: &[REF_PRIV_GROUPS, REF_SECURING_DA],
};

impl Check for PrivilegedAccountCount {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_011
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // privileged_accounts() is already expanded and deduplicated per account.
        let active: Vec<_> = ctx
            .privileged_accounts()
            .filter(|(_, a)| a.kind == AccountKind::User && a.is_enabled())
            .collect();
        let n = active.len();
        let t = ctx.thresholds;
        let severity = if n > t.privileged_accounts_high as usize {
            Severity::High
        } else if n > t.privileged_accounts_warn as usize {
            Severity::Medium
        } else {
            return Outcome::Pass;
        };
        // shortcut: lists every account (can be long), upgrade by capping if reports get unwieldy.
        let affected = active
            .iter()
            .map(|(i, a)| {
                AffectedObject::account(a, format!("Gruppen: {}", ctx.privileged_groups_of(*i).join(", ")))
            })
            .collect();
        Outcome::Finding {
            severity,
            summary: format!(
                "{n} aktive Benutzerkonten in privilegierten Gruppen (Schwellwerte: > {} mittel, > {} hoch).",
                t.privileged_accounts_warn, t.privileged_accounts_high
            ),
            affected,
        }
    }
}

#[cfg(test)]
mod priv011_tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::sid::well_known as wk;

    fn snap_with(n: u32) -> crate::model::Snapshot {
        let mut snap = base();
        let users: Vec<_> = (0..n).map(|i| user(&format!("adm{i}"), 3000 + i)).collect();
        let dns: Vec<String> = users.iter().map(|u| u.dn.clone()).collect();
        snap.accounts.extend(users);
        let refs: Vec<&str> = dns.iter().map(String::as_str).collect();
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &refs);
        snap
    }

    fn sev(snap: &crate::model::Snapshot, t: &Thresholds) -> Option<Severity> {
        match PrivilegedAccountCount.run(&Context::new(snap, t)) {
            Outcome::Finding { severity, .. } => Some(severity),
            _ => None,
        }
    }

    #[test]
    fn thresholds() {
        let t = Thresholds::default();
        assert_eq!(sev(&snap_with(10), &t), None);
        // +1 Administrator from base()
        assert_eq!(sev(&snap_with(49), &t), None);
        assert_eq!(sev(&snap_with(50), &t), Some(Severity::Medium));
        assert_eq!(sev(&snap_with(100), &t), Some(Severity::High));
        let strict = Thresholds { privileged_accounts_warn: 5, privileged_accounts_high: 8, ..t };
        assert_eq!(sev(&snap_with(6), &strict), Some(Severity::Medium));
    }

    #[test]
    fn disabled_not_counted() {
        let t = Thresholds::default();
        let mut snap = snap_with(60);
        for a in snap.accounts.iter_mut().filter(|a| a.sam.starts_with("adm")) {
            a.uac |= uac::ACCOUNTDISABLE;
        }
        assert_eq!(sev(&snap, &t), None);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::sid::well_known as wk;

    fn run(check: &dyn Check, snap: &crate::model::Snapshot) -> Outcome {
        let t = Thresholds::default();
        check.run(&Context::new(snap, &t))
    }

    fn finding(o: Outcome) -> (Severity, Vec<AffectedObject>) {
        match o {
            Outcome::Finding {
                severity, affected, ..
            } => (severity, affected),
            other => panic!("Befund erwartet, war {other:?}"),
        }
    }

    #[test]
    fn priv009_priv010_recent_and_disabled() {
        let mut snap = base();
        assert_eq!(run(&RecentPrivileged, &snap), Outcome::Pass);
        assert_eq!(run(&DisabledPrivileged, &snap), Outcome::Pass);
        let mut fresh = user("fresh_admin", 6000);
        fresh.when_created = Some(days_ago(3));
        let mut old = user("old_admin", 6001);
        old.uac |= crate::model::flags::uac::ACCOUNTDISABLE;
        snap.accounts.push(fresh.clone());
        snap.accounts.push(old.clone());
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&fresh.dn, &old.dn]);
        let (sev, aff) = finding(run(&RecentPrivileged, &snap));
        assert_eq!((sev, aff.len(), aff[0].name.as_str()), (Severity::Low, 1, "fresh_admin"));
        let (_, aff) = finding(run(&DisabledPrivileged, &snap));
        assert_eq!((aff.len(), aff[0].name.as_str()), (1, "old_admin"));
    }

    #[test]
    fn priv001_lists_members_and_rates_operators() {
        let mut snap = base();
        let op = user("op1", 1300);
        let mut ops = group(
            "Account Operators",
            wk::builtin(wk::BUILTIN_ACCOUNT_OPERATORS),
            &[&op.dn],
        );
        ops.dn = format!("CN=Account Operators,CN=Builtin,{DOMAIN_DN}");
        snap.accounts.push(op);
        snap.groups.push(ops);
        let (sev, affected) = finding(run(&PrivilegedGroupMembers, &snap));
        assert_eq!(sev, Severity::Medium);
        assert!(affected.iter().any(|a| a.name == "op1" && a.detail.contains("Account Operators")));
        assert!(affected.iter().any(|a| a.name == "Administrator"));
    }

    #[test]
    fn priv001_many_domain_admins_is_high() {
        let mut snap = base();
        let mut dns = Vec::new();
        for i in 0..11 {
            let u = user(&format!("da{i}"), 1400 + i);
            dns.push(u.dn.clone());
            snap.accounts.push(u);
        }
        let refs: Vec<&str> = dns.iter().map(String::as_str).collect();
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &refs);
        // Schema Admins emptied so only the DA rule drives severity.
        snap.groups.retain(|g| g.sam != "Schema Admins");
        let (sev, _) = finding(run(&PrivilegedGroupMembers, &snap));
        assert_eq!(sev, Severity::High);
    }

    #[test]
    fn priv002_protected_users_and_sensitive_flag() {
        let mut snap = base();
        let mut good = user("adm_good", 1500);
        good.uac |= uac::NOT_DELEGATED;
        let bad = user("adm_bad", 1501);
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&good.dn, &bad.dn]);
        set_group_members(&mut snap, wk::RID_PROTECTED_USERS, &[&good.dn]);
        snap.accounts.extend([good, bad]);
        let (_, affected) = finding(run(&PrivilegedDelegationProtection, &snap));
        let names: Vec<_> = affected.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"adm_bad"));
        assert!(!names.contains(&"adm_good"));
        let bad = affected.iter().find(|a| a.name == "adm_bad").unwrap();
        assert!(bad.detail.contains("Protected Users") && bad.detail.contains("delegiert"));
    }

    #[test]
    fn priv003_old_and_never_expiring() {
        let mut snap = base();
        let mut old = user("adm_old", 1600);
        old.pwd_last_set = Some(days_ago(800));
        old.uac |= uac::DONT_EXPIRE_PASSWORD;
        let fresh = user("adm_fresh", 1601);
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&old.dn, &fresh.dn]);
        snap.accounts.extend([old, fresh]);
        let (sev, affected) = finding(run(&PrivilegedPasswordHygiene, &snap));
        assert_eq!(sev, Severity::High);
        assert_eq!(affected.len(), 1);
        assert!(affected[0].detail.contains("800 Tage"));
    }

    #[test]
    fn priv004_orphaned_admincount() {
        let mut snap = base();
        let mut ex = user("ex_admin", 1700);
        ex.admin_count = true;
        snap.accounts.push(ex);
        let mut old_group = group("OldAdmins", dom_sid().with_rid(1701), &[]);
        old_group.admin_count = true;
        snap.groups.push(old_group);
        let (sev, affected) = finding(run(&OrphanedAdminCount, &snap));
        assert_eq!(sev, Severity::Low);
        let names: Vec<_> = affected.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, vec!["ex_admin", "OldAdmins"]);
        // Administrator, krbtgt, Domain Admins, Administrators are protected.
    }

    #[test]
    fn priv005_krbtgt_age() {
        let mut snap = base();
        assert_eq!(run(&KrbtgtPasswordAge, &snap), Outcome::Pass);
        let k = idx(&snap, "krbtgt");
        snap.accounts[k].pwd_last_set = Some(days_ago(365));
        assert_eq!(run(&KrbtgtPasswordAge, &snap), Outcome::Pass);
        snap.accounts[k].pwd_last_set = Some(days_ago(400));
        assert_eq!(finding(run(&KrbtgtPasswordAge, &snap)).0, Severity::Medium);
        snap.accounts[k].pwd_last_set = Some(days_ago(2000));
        let mut rodc = user("krbtgt_12345", 1800);
        rodc.pwd_last_set = Some(days_ago(10));
        snap.accounts.push(rodc);
        let (sev, affected) = finding(run(&KrbtgtPasswordAge, &snap));
        assert_eq!(sev, Severity::High);
        assert_eq!(affected.len(), 1);
        snap.accounts.retain(|a| !a.sam.starts_with("krbtgt"));
        assert!(matches!(run(&KrbtgtPasswordAge, &snap), Outcome::NotApplicable(_)));
    }
}
