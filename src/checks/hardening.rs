//! Additional baseline checks (after M5), several categories. All work on
//! data the collector already reads via LDAP.

use std::collections::BTreeSet;

use super::acl::Principals;
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::flags::{enc_types, uac};
use crate::model::sd::SecurityDescriptor;
use crate::model::sid::well_known as wk;
use crate::model::time::format_date;
use crate::model::{Account, AccountKind, Sid};

const REF_GUEST: &str = "https://learn.microsoft.com/de-de/windows/security/threat-protection/security-policy-settings/accounts-guest-account-status";
const REF_PRIMARY_GROUP: &str = "https://learn.microsoft.com/de-de/windows/win32/adschema/a-primarygroupid";
const REF_PRE_WIN2K: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/manage/understand-security-groups#pre-windows-2000-compatible-access";
const REF_UNIX_PWD: &str = "https://learn.microsoft.com/de-de/windows/win32/adschema/a-unixuserpassword";
const REF_DC_PWD: &str = "https://learn.microsoft.com/de-de/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age";
const REF_BUILTIN_ADMIN: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/appendix-d--securing-built-in-administrator-accounts-in-active-directory";
const REF_SMARTCARD: &str = "https://learn.microsoft.com/de-de/windows-server/security/credentials-protection-and-management/whats-new-in-credential-protection#rolling-public-key-only-users-ntlm-secrets";
const REF_GMSA: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview";
const REF_BACKUP: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/manage/ad-forest-recovery-backing-up-a-full-server";
const REF_CVE_42291: &str = "https://support.microsoft.com/de-de/topic/kb5008383-active-directory-permissions-updates-cve-2021-42291-536d5555-ffba-4248-a60e-d6cbc849cde1";
const REF_DS_HEURISTICS: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled";

// ---------------------------------------------------------------- HYG-008

pub struct GuestEnabled;

static HYG_008: CheckMeta = CheckMeta {
    id: "HYG-008",
    title: "Gastkonto der Domäne aktiviert",
    category: Category::AccountHygiene,
    rationale: "Das integrierte Gastkonto hat typischerweise kein Kennwort. Ist es aktiviert, \
                können sich Unbekannte ohne eigene Anmeldedaten an Domänenressourcen anmelden \
                und das Verzeichnis auslesen.",
    recommendation: "Gastkonto deaktivieren (Disable-ADAccount -Identity Guest bzw. „Gast“).",
    references: &[REF_GUEST],
};

impl Check for GuestEnabled {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_008
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let guest_sid = ctx.snap.domain.sid.with_rid(wk::RID_GUEST);
        let affected: Vec<_> = ctx
            .accounts()
            .filter(|(_, a)| a.sid == guest_sid && a.is_enabled())
            .map(|(_, a)| AffectedObject::account(a, "aktiviert"))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: "Das Gastkonto der Domäne ist aktiviert.".into(),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-009

pub struct PasswordInDescription;

static HYG_009: CheckMeta = CheckMeta {
    id: "HYG-009",
    title: "Kennwort-Hinweise im Beschreibungsfeld",
    category: Category::AccountHygiene,
    rationale: "Das Attribut description ist für jeden Domänenbenutzer lesbar. Kennwörter, die \
                dort „vorübergehend“ notiert werden, kann jeder Mitarbeiter und jede Schadsoftware \
                im Netz auslesen. Gemeldet werden Beschreibungen mit typischen Schlüsselwörtern; \
                der Text selbst wird im Bericht nicht wiedergegeben.",
    recommendation: "Beschreibung bereinigen und das betroffene Kennwort sofort ändern, da es als \
                     bekannt gelten muss. Kennwörter in einem Kennwortmanager ablegen.",
    references: &[],
};

const PWD_KEYWORDS: &[&str] = &[
    "passwort", "password", "kennwort", "passwd", "pwd", "pw:", "pw=", "pw ", "kw:", "pass:", "pass=",
];

/// First keyword found (case-insensitive), so the report never repeats the secret.
fn password_keyword(text: &str) -> Option<&'static str> {
    let t = text.to_lowercase();
    PWD_KEYWORDS.iter().copied().find(|k| t.contains(k))
}

impl Check for PasswordInDescription {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_009
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            let Some(k) = a.description.as_deref().and_then(password_keyword) else {
                continue;
            };
            let mut detail = format!("Beschreibung enthält „{}“", k.trim());
            if ctx.is_privileged(i) {
                severity = Severity::High;
                detail.push_str("; PRIVILEGIERT");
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
            summary: format!(
                "{} Konten haben vermutlich ein Kennwort im Beschreibungsfeld.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-006

pub struct UnusualPrimaryGroup;

static PRIV_006: CheckMeta = CheckMeta {
    id: "PRIV-006",
    title: "Ungewöhnliche primäre Gruppe (versteckte Mitgliedschaft)",
    category: Category::PrivilegedAccounts,
    rationale: "Die Mitgliedschaft in der primären Gruppe (primaryGroupID) erscheint nicht im \
                member-Attribut der Gruppe und wird von vielen Werkzeugen und Admins übersehen. \
                Angreifer nutzen das, um Hintertür-Konten z. B. in Domain Admins oder Domain \
                Controllers zu verstecken. Ein Nicht-DC mit primärer Gruppe Domain Controllers \
                erhält u. a. Replikationsrechte (DCSync).",
    recommendation: "primaryGroupID auf den Standard zurücksetzen (Benutzer 513 Domain Users, \
                     Computer 515 Domain Computers, DCs 516, RODCs 521). Ist die Mitgliedschaft \
                     gewollt, das Konto stattdessen regulär (member) aufnehmen. Unerklärliche \
                     Fälle als Sicherheitsvorfall behandeln.",
    references: &[REF_PRIMARY_GROUP],
};

/// Default primaryGroupID(s) for an account; None = not evaluated.
fn expected_primary_groups(a: &Account) -> Option<&'static [u32]> {
    if a.is_rodc() {
        return Some(&[wk::RID_READONLY_DOMAIN_CONTROLLERS]);
    }
    if a.is_domain_controller() {
        return Some(&[wk::RID_DOMAIN_CONTROLLERS]);
    }
    match a.kind {
        AccountKind::Trust => None,
        AccountKind::User => Some(&[wk::RID_DOMAIN_USERS, wk::RID_DOMAIN_GUESTS]),
        AccountKind::Computer
        | AccountKind::ManagedServiceAccount
        | AccountKind::GroupManagedServiceAccount
        | AccountKind::DelegatedManagedServiceAccount => Some(&[wk::RID_DOMAIN_COMPUTERS]),
    }
}

impl Check for UnusualPrimaryGroup {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_006
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let dom = &ctx.snap.domain.sid;
        // RIDs of privileged groups of this domain, plus the DC groups.
        let mut priv_rids: Vec<u32> = ctx
            .privileged_groups()
            .iter()
            .filter_map(|pg| pg.group.and_then(|g| ctx.group(g)))
            .filter(|g| g.sid.is_in_domain(dom))
            .filter_map(|g| g.sid.rid())
            .collect();
        priv_rids.extend([wk::RID_DOMAIN_CONTROLLERS, wk::RID_READONLY_DOMAIN_CONTROLLERS]);

        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for (_, a) in ctx.accounts() {
            let (Some(rid), Some(expected)) = (a.primary_group_rid, expected_primary_groups(a)) else {
                continue;
            };
            if expected.contains(&rid) {
                continue;
            }
            let name = ctx
                .group_index_by_sid(&dom.with_rid(rid))
                .and_then(|g| ctx.group(g))
                .map_or_else(|| format!("RID {rid}"), |g| g.sam.clone());
            let mut detail = format!("primäre Gruppe {name} ({rid}), erwartet {}", expected[0]);
            if priv_rids.contains(&rid) {
                severity = Severity::High;
                detail.push_str("; PRIVILEGIERTE Gruppe");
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
            summary: format!("{} Konten haben eine ungewöhnliche primäre Gruppe.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-008

pub struct PreWindows2000Access;

static DOM_008: CheckMeta = CheckMeta {
    id: "DOM-008",
    title: "„Prä-Windows 2000 kompatibler Zugriff“ für Everyone/Anonym/Authentifizierte Benutzer",
    category: Category::DomainConfiguration,
    rationale: "Die Gruppe hat weitreichende Leserechte auf Benutzer- und Gruppenobjekte. Enthält \
                sie Everyone oder ANONYMOUS LOGON, können nicht angemeldete Angreifer Benutzer, \
                Gruppen und Kennwortrichtlinie auflisten (Grundlage für Password Spraying). \
                Authenticated Users ist ein Altlasten-Standard aus Upgrades und erweitert die \
                Leserechte jedes Benutzers.",
    recommendation: "Everyone und ANONYMOUS LOGON aus der Gruppe entfernen. Authenticated Users \
                     entfernen, nachdem geprüft ist, dass keine Altanwendungen (z. B. NT4-Dienste, \
                     alte RAS-Server) darauf angewiesen sind.",
    references: &[REF_PRE_WIN2K],
};

impl Check for PreWindows2000Access {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_008
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let sid = wk::builtin(wk::BUILTIN_PRE_WIN2K);
        let Some(gi) = ctx.group_index_by_sid(&sid) else {
            return Outcome::NotApplicable("Gruppe S-1-5-32-554 nicht im Snapshot.".into());
        };
        let members = ctx.members_recursive(gi);
        let dn = ctx.group(gi).map(|g| g.dn.clone()).unwrap_or_default();
        let checks: [(Sid, &str, Severity); 3] = [
            (wk::everyone(), "Everyone", Severity::High),
            (Sid::new(5, &[7]), "ANONYMOUS LOGON", Severity::High),
            (wk::authenticated_users(), "Authenticated Users", Severity::Low),
        ];
        let mut severity = Severity::Info;
        let mut affected = Vec::new();
        for (s, name, sev) in checks {
            if members.foreign.contains(&s) {
                severity = severity.min(sev);
                affected.push(AffectedObject::new(name, dn.clone(), "Mitglied von Prä-Windows 2000 kompatibler Zugriff"));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "Prä-Windows 2000 kompatibler Zugriff enthält {}.",
                affected.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-009

pub struct AnonymousLdap;

static DOM_009: CheckMeta = CheckMeta {
    id: "DOM-009",
    title: "Anonyme LDAP-Abfragen erlaubt (dSHeuristics)",
    category: Category::DomainConfiguration,
    rationale: "Steht das 7. Zeichen von dSHeuristics (fLDAPBlockAnonOps) auf „2“, beantworten \
                die DCs der gesamten Gesamtstruktur LDAP-Abfragen ohne Anmeldung. Zusammen mit \
                großzügigen Leserechten (z. B. ANONYMOUS LOGON in Prä-Windows 2000 kompatibler \
                Zugriff) kann jeder im Netz das Verzeichnis auslesen.",
    recommendation: "7. Zeichen von dSHeuristics auf „0“ setzen bzw. das Attribut leeren, sofern \
                     keine Anwendung nachweislich anonymes LDAP braucht (Objekt CN=Directory \
                     Service,CN=Windows NT,CN=Services in der Konfigurationspartition).",
    references: &[REF_DS_HEURISTICS],
};

impl Check for AnonymousLdap {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_009
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // shortcut: snapshots before this check have ds_heuristics = None and show
        // "passed"; acceptable since the default (unset) is the safe value.
        let Some(h) = &ctx.snap.forest.ds_heuristics else {
            return Outcome::Pass;
        };
        if h.chars().nth(6) != Some('2') {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::High,
            summary: "Anonyme LDAP-Operationen sind gesamtstrukturweit erlaubt.".into(),
            affected: vec![AffectedObject::new(
                "dSHeuristics",
                format!("CN=Directory Service,CN=Windows NT,CN=Services,{}", ctx.snap.forest.configuration_dn),
                format!("dSHeuristics = {h}"),
            )],
        }
    }
}

// ---------------------------------------------------------------- DOM-019

pub struct DsHeuristicsMisc;

static DOM_019: CheckMeta = CheckMeta {
    id: "DOM-019",
    title: "Weitere gefährliche dSHeuristics-Einstellungen",
    category: Category::DomainConfiguration,
    rationale: "Neben dem anonymen LDAP (DOM-009) steuert dSHeuristics weitere \
                sicherheitsrelevante Verhalten gesamtstrukturweit: anonyme NSPI-Aufrufe \
                (fAllowAnonNSPI, 8. Zeichen), abgeschaltete UPN-/SPN-Eindeutigkeitsprüfung \
                (21. Zeichen, hebelt die Abhilfe für CVE-2021-42282 aus), fDoListObject \
                (3. Zeichen, List-Object-Modus) sowie die Härtung gegen CVE-2021-42291 \
                (28. Zeichen AttributeAuthorizationOnLDAPAdd, 29. Zeichen \
                BlockOwnerImplicitRights; „2“ schaltet Auditierung und Schutz ab, „0“ \
                protokolliert nur).",
    recommendation: "Die genannten Zeichen von dSHeuristics auf den sicheren Wert setzen \
                     (8. und 21. Zeichen „0“, 3. Zeichen „0“ sofern List-Object nicht bewusst \
                     genutzt wird, 28./29. Zeichen „1“ nach Prüfung der Auditereignisse) \
                     und Abweichungen begründet dokumentieren.",
    references: &[REF_DS_HEURISTICS, REF_CVE_42291],
};

impl Check for DsHeuristicsMisc {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_019
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(h) = &ctx.snap.forest.ds_heuristics else {
            return Outcome::Pass;
        };
        let c: Vec<char> = h.chars().collect();
        // Positions are 1-based as in MS-ADTS; an omitted (truncated) character is the default.
        let at = |pos: usize| c.get(pos - 1).copied();
        let mut rows: Vec<(Severity, &str)> = Vec::new();
        if at(8).is_some_and(|x| x != '0') {
            rows.push((Severity::High, "fAllowAnonNSPI (8. Zeichen): anonyme NSPI-Aufrufe erlaubt"));
        }
        if at(21).is_some_and(|x| x != '0') {
            rows.push((Severity::Medium, "DoNotVerifyUPNAndOrSPNUniqueness (21. Zeichen): UPN-/SPN-Eindeutigkeitsprüfung abgeschaltet"));
        }
        // shortcut: only an explicit "2" (protection off) or "0" (audit only) is judged;
        // an unset character is not reported because the DC patch level is unknown.
        // Upgrade when DC build numbers are collected.
        match at(28) {
            Some('2') => rows.push((Severity::Medium, "AttributeAuthorizationOnLDAPAdd (28. Zeichen) = 2: CVE-2021-42291-Schutz und Auditierung abgeschaltet")),
            Some('0') => rows.push((Severity::Low, "AttributeAuthorizationOnLDAPAdd (28. Zeichen) = 0: CVE-2021-42291 nur im Audit-Modus")),
            _ => {}
        }
        match at(29) {
            Some('2') => rows.push((Severity::Medium, "BlockOwnerImplicitRights (29. Zeichen) = 2: CVE-2021-42291-Schutz und Auditierung abgeschaltet")),
            Some('0') => rows.push((Severity::Low, "BlockOwnerImplicitRights (29. Zeichen) = 0: CVE-2021-42291 nur im Audit-Modus")),
            _ => {}
        }
        if at(3) == Some('1') {
            rows.push((Severity::Low, "fDoListObject (3. Zeichen): List-Object-Modus aktiv"));
        }
        let Some(severity) = rows.iter().map(|r| r.0).min() else {
            return Outcome::Pass;
        };
        let dn = format!("CN=Directory Service,CN=Windows NT,CN=Services,{}", ctx.snap.forest.configuration_dn);
        Outcome::Finding {
            severity,
            summary: format!("{} gefährliche oder abgeschwächte dSHeuristics-Einstellung(en).", rows.len()),
            affected: rows.iter().map(|(_, d)| AffectedObject::new("dSHeuristics", dn.clone(), *d)).collect(),
        }
    }
}

// ---------------------------------------------------------------- DOM-010

pub struct LastBackup;

static DOM_010: CheckMeta = CheckMeta {
    id: "DOM-010",
    title: "Letzte AD-Sicherung",
    category: Category::DomainConfiguration,
    rationale: "Ohne aktuelle Sicherung des Verzeichnisses ist nach Ransomware, Fehlkonfiguration \
                oder Kompromittierung keine verlässliche Wiederherstellung möglich. Jede Sicherung \
                über die AD-Backup-API ändert dSASignature am Domänenobjekt.",
    recommendation: "Mindestens einen DC je Domäne regelmäßig per Systemstatus-Sicherung \
                     (Windows Server Backup oder AD-fähige Backup-Software) sichern und \
                     Wiederherstellung üben.",
    references: &[REF_BACKUP],
};

impl Check for LastBackup {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_010
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(m) = ctx.snap.domain.backup_meta else {
            return Outcome::NotApplicable("Replikationsmetadaten nicht erfasst.".into());
        };
        let age = ctx.age_days(m.last_change);
        if age <= i64::from(ctx.thresholds.backup_max_age_days) {
            return Outcome::Pass;
        }
        // Version 1 = unchanged since the domain was created.
        let detail = if m.version <= 1 {
            "dSASignature nie geändert – vermutlich noch nie gesichert".to_owned()
        } else {
            format!("letzte Sicherung am {} (vor {age} Tagen)", format_date(m.last_change))
        };
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!("Die letzte AD-Sicherung ist älter als {} Tage.", ctx.thresholds.backup_max_age_days),
            affected: vec![AffectedObject::new(ctx.snap.domain.dns_name.clone(), ctx.snap.domain.dn.clone(), detail)],
        }
    }
}

// ---------------------------------------------------------------- HYG-010

pub struct PasswordAttributes;

static HYG_010: CheckMeta = CheckMeta {
    id: "HYG-010",
    title: "Kennwort-Attribute gesetzt (userPassword, unixUserPassword, msSFU30Password)",
    category: Category::AccountHygiene,
    rationale: "Diese Attribute stammen aus UNIX-/LDAP-Integrationen und enthalten oft das \
                Kennwort im Klartext oder als schwachen Hash. Sie sind meist für alle \
                authentifizierten Benutzer lesbar.",
    recommendation: "Attribute leeren, die betroffenen Kennwörter ändern und die Anwendung, \
                     die sie schreibt, auf sichere Authentifizierung umstellen.",
    references: &[REF_UNIX_PWD],
};

impl Check for PasswordAttributes {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_010
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let idx: Vec<usize> = (0..ctx.snap.accounts.len())
            .filter(|&i| !ctx.snap.accounts[i].password_attributes.is_empty())
            .collect();
        if idx.is_empty() {
            return Outcome::Pass;
        }
        let privileged = idx.iter().any(|&i| ctx.is_privileged(i));
        let hits: Vec<&Account> = idx.iter().map(|&i| &ctx.snap.accounts[i]).collect();
        Outcome::Finding {
            severity: if privileged { Severity::High } else { Severity::Medium },
            summary: format!("{} Konten haben ein Kennwort-Attribut gesetzt.", hits.len()),
            affected: hits
                .iter()
                .map(|a| AffectedObject::new(a.sam.clone(), a.dn.clone(), a.password_attributes.join(", ")))
                .collect(),
        }
    }
}

// ---------------------------------------------------------------- PRIV-007

pub struct PrivilegedGmsaReaders;

static PRIV_007: CheckMeta = CheckMeta {
    id: "PRIV-007",
    title: "Kennwort privilegierter gMSA für nicht privilegierte Principals abrufbar",
    category: Category::PrivilegedAccounts,
    rationale: "Wer in msDS-GroupMSAMembership eines gMSA steht, kann dessen Kennwort \
                (msDS-ManagedPassword) abrufen und sich als das Dienstkonto anmelden. Ist das \
                gMSA privilegiert, führt jedes Konto dieser Liste – und jeder Computer, auf dem \
                es angemeldet ist – direkt zu Tier 0.",
    recommendation: "Privilegierte gMSA nur auf Tier-0-Systemen verwenden und \
                     PrincipalsAllowedToRetrieveManagedPassword auf diese Systeme beschränken; \
                     besser: gMSA aus privilegierten Gruppen entfernen.",
    references: &[REF_GMSA],
};

impl Check for PrivilegedGmsaReaders {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_007
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let p = Principals::new(ctx);
        let mut affected = Vec::new();
        let mut unread = Vec::new();
        for (i, a) in ctx.accounts() {
            if a.kind != AccountKind::GroupManagedServiceAccount || !ctx.is_privileged(i) {
                continue;
            }
            let Some(sd) = a.gmsa_readers.as_ref().and_then(|b| SecurityDescriptor::parse(&b.0).ok()) else {
                unread.push(a.sam.as_str());
                continue;
            };
            let mut readers: BTreeSet<String> = sd
                .allow_aces()
                .filter_map(|ace| ace.sid.as_ref())
                .filter(|s| !p.is_tier0(s))
                .map(|s| p.name(s))
                .collect();
            if sd.has_null_dacl() {
                readers.insert("Everyone (NULL-DACL)".into());
            }
            if !readers.is_empty() {
                let list: Vec<&str> = readers.iter().map(String::as_str).collect();
                affected.push(AffectedObject::account(a, format!("Kennwort abrufbar für: {}", list.join(", "))));
            }
        }
        if affected.is_empty() {
            return if unread.is_empty() {
                Outcome::Pass
            } else {
                Outcome::NotApplicable(format!("msDS-GroupMSAMembership nicht lesbar: {}", unread.join(", ")))
            };
        }
        Outcome::Finding {
            severity: Severity::Critical,
            summary: format!(
                "{} privilegierte gMSA geben ihr Kennwort an nicht privilegierte Principals heraus.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-008

pub struct BuiltinAdminUsed;

/// lastLogonTimestamp lags up to ~14 days; 35 days means "used last month".
const BUILTIN_ADMIN_RECENT_DAYS: i64 = 35;

static PRIV_008: CheckMeta = CheckMeta {
    id: "PRIV-008",
    title: "Eingebautes Administratorkonto wird regelmäßig verwendet",
    category: Category::PrivilegedAccounts,
    rationale: "Das Konto mit RID 500 lässt sich nicht sperren, ist allgemein bekannt und meist \
                von mehreren Personen genutzt. Wird es im Alltag verwendet, fehlt die \
                Nachvollziehbarkeit, und sein Kennwort liegt oft in vielen Händen.",
    recommendation: "Für die Administration persönliche, benannte Admin-Konten verwenden; das \
                     eingebaute Konto nur als Notfallkonto mit langem, sicher verwahrtem Kennwort.",
    references: &[REF_BUILTIN_ADMIN],
};

impl Check for BuiltinAdminUsed {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_008
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<AffectedObject> = ctx
            .snap
            .accounts
            .iter()
            .filter(|a| a.kind == AccountKind::User && a.rid() == Some(wk::RID_ADMINISTRATOR))
            .filter_map(|a| {
                let t = a.last_logon_timestamp?;
                let age = ctx.age_days(t);
                (age <= BUILTIN_ADMIN_RECENT_DAYS)
                    .then(|| AffectedObject::account(a, format!("letzte Anmeldung am {} (vor {age} Tagen)", format_date(t))))
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!(
                "Das eingebaute Administratorkonto wurde in den letzten {BUILTIN_ADMIN_RECENT_DAYS} Tagen verwendet."
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- HYG-011

pub struct SmartcardStaleHash;

/// The NT hash of a smart-card-only account changes only when the flag is set
/// again or the hash is rolled; older than a year = effectively permanent.
const SMARTCARD_HASH_MAX_AGE_DAYS: i64 = 365;

static HYG_011: CheckMeta = CheckMeta {
    id: "HYG-011",
    title: "Smartcard-pflichtige Konten mit altem Kennwort-Hash",
    category: Category::AccountHygiene,
    rationale: "Bei „Smartcard ist für interaktive Anmeldung erforderlich“ setzt AD ein zufälliges \
                Kennwort, das sich danach nicht mehr ändert. Wer den NT-Hash einmal erbeutet, kann \
                sich damit (Pass-the-Hash, NTLM) dauerhaft als dieses Konto anmelden.",
    recommendation: "Ab Domänenfunktionsebene 2016 „Ablauf NTLM-Geheimnisse für Smartcard-Konten“ \
                     (msDS-ExpirePasswordsOnSmartCardOnlyAccounts) aktivieren; sonst das Flag \
                     regelmäßig aus- und wieder einschalten, um den Hash zu erneuern.",
    references: &[REF_SMARTCARD],
};

impl Check for SmartcardStaleHash {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_011
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            if !a.is_enabled() || !a.has_flag(uac::SMARTCARD_REQUIRED) {
                continue;
            }
            let detail = match a.pwd_last_set {
                Some(t) if ctx.age_days(t) > SMARTCARD_HASH_MAX_AGE_DAYS => {
                    format!("Kennwort-Hash seit {} unverändert", format_date(t))
                }
                Some(_) => continue,
                None => "pwdLastSet = 0".to_owned(),
            };
            if ctx.is_privileged(i) {
                severity = Severity::High;
            }
            affected.push(AffectedObject::account(a, detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} Smartcard-pflichtige Konten haben einen Kennwort-Hash, der älter als {SMARTCARD_HASH_MAX_AGE_DAYS} Tage ist.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-011

pub struct StaleDcPassword;

/// DCs change their machine password every 30 days (default); 45 leaves slack.
const DC_PASSWORD_MAX_AGE_DAYS: i64 = 45;

static DOM_011: CheckMeta = CheckMeta {
    id: "DOM-011",
    title: "Domain Controller mit veraltetem Computerkennwort",
    category: Category::DomainConfiguration,
    rationale: "Ein DC ändert sein Computerkennwort standardmäßig alle 30 Tage. Ein deutlich \
                älteres Kennwort deutet auf einen nicht mehr existierenden DC (Metadaten nicht \
                bereinigt), Replikationsprobleme oder abgeschaltete Kennwortänderung hin.",
    recommendation: "Nicht mehr vorhandene DCs per Metadatenbereinigung entfernen; bei aktiven \
                     DCs Replikation (repadmin /replsummary) und die Richtlinie \
                     „Änderungen von Computerkontokennwörtern deaktivieren“ prüfen.",
    references: &[REF_DC_PWD],
};

impl Check for StaleDcPassword {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_011
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<AffectedObject> = ctx
            .snap
            .accounts
            .iter()
            .filter(|a| a.is_domain_controller() && a.is_enabled())
            .filter_map(|a| {
                let detail = match a.pwd_last_set {
                    None => "Kennwort nie gesetzt".to_owned(),
                    Some(t) if ctx.age_days(t) > DC_PASSWORD_MAX_AGE_DAYS => {
                        format!("Kennwort zuletzt am {} geändert (vor {} Tagen)", format_date(t), ctx.age_days(t))
                    }
                    Some(_) => return None,
                };
                Some(AffectedObject::new(a.sam.clone(), a.dn.clone(), detail))
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!(
                "{} Domain Controller haben ihr Computerkennwort seit über {DC_PASSWORD_MAX_AGE_DAYS} Tagen nicht geändert.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-012

pub struct AdminSdExMask;

static DOM_012: CheckMeta = CheckMeta {
    id: "DOM-012",
    title: "Operator-Gruppen vom AdminSDHolder-Schutz ausgenommen (dSHeuristics)",
    category: Category::DomainConfiguration,
    rationale: "Das 16. Zeichen von dSHeuristics (dwAdminSDExMask) nimmt Account, Server, Print \
                oder Backup Operators von SDProp aus. Deren Mitglieder verlieren den \
                AdminSDHolder-Schutz; Rechte, die jemand auf ihnen vergibt, werden nicht mehr \
                zurückgesetzt. Angreifer nutzen das als unauffällige Hintertür.",
    recommendation: "16. Zeichen von dSHeuristics auf „0“ setzen (bzw. Attribut leeren) und \
                     adminCount/ACLs der betroffenen Konten und Gruppen prüfen und bereinigen.",
    references: &[REF_DS_HEURISTICS],
};

impl Check for AdminSdExMask {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_012
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(h) = &ctx.snap.forest.ds_heuristics else {
            return Outcome::Pass;
        };
        let Some(mask) = h.chars().nth(15).and_then(|c| c.to_digit(16)).filter(|&m| m & 0xF != 0) else {
            return Outcome::Pass;
        };
        let groups: Vec<&str> = [(1, "Account Operators"), (2, "Server Operators"), (4, "Print Operators"), (8, "Backup Operators")]
            .into_iter()
            .filter(|(bit, _)| mask & bit != 0)
            .map(|(_, n)| n)
            .collect();
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!("Vom AdminSDHolder-Schutz ausgenommen: {}.", groups.join(", ")),
            affected: vec![AffectedObject::new(
                "dSHeuristics",
                format!("CN=Directory Service,CN=Windows NT,CN=Services,{}", ctx.snap.forest.configuration_dn),
                format!("dSHeuristics = {h}"),
            )],
        }
    }
}

// ---------------------------------------------------------------- HYG-012

pub struct AzureSsoPassword;

/// Microsoft recommends rolling the Kerberos decryption key every 30 days.
const AZURE_SSO_MAX_AGE_DAYS: i64 = 30;
const NO_AES: &str = "kein AES in msDS-SupportedEncryptionTypes";

static HYG_012: CheckMeta = CheckMeta {
    id: "HYG-012",
    title: "Entra-SSO-Konto AZUREADSSOACC$ mit altem Kennwort oder ohne AES",
    category: Category::AccountHygiene,
    rationale: "Das Computerkonto AZUREADSSOACC$ (nahtloses Single Sign-On für Entra ID) wird \
                nicht automatisch erneuert. Sein Schlüssel erlaubt das Fälschen von \
                Kerberos-Tickets für jeden synchronisierten Benutzer gegenüber Entra ID \
                („Silver Ticket“); je älter, desto länger nutzbar nach einem Diebstahl.",
    recommendation: "Schlüssel mit Update-AzureADSSOForest (bzw. Microsoft Entra Connect) \
                     mindestens alle 30 Tage erneuern; Vorgang planen oder automatisieren. \
                     msDS-SupportedEncryptionTypes des Kontos auf AES256 (16) setzen und danach den \
                     Schlüssel erneuern. \
                     Wird das SSO nicht gebraucht, Funktion und Konto entfernen.",
    references: &["https://learn.microsoft.com/de-de/entra/identity/hybrid/connect/how-to-connect-sso-faq"],
};

impl Check for AzureSsoPassword {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_012
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some((_, a)) = ctx.accounts().find(|(_, a)| a.is_entra_sso()) else {
            return Outcome::Pass;
        };
        let age = a.pwd_last_set.map(|t| ctx.age_days(t));
        let no_aes = a.supported_enc_types.is_none_or(|e| e & enc_types::AES_ANY == 0);
        if age.is_some_and(|d| d <= AZURE_SSO_MAX_AGE_DAYS) {
            if !no_aes {
                return Outcome::Pass;
            }
            return Outcome::Finding {
                severity: Severity::Low,
                summary: "AZUREADSSOACC$ ist nicht für AES konfiguriert.".into(),
                affected: vec![AffectedObject::account(a, NO_AES)],
            };
        }
        let (severity, mut detail) = match (a.pwd_last_set, age) {
            (Some(t), Some(d)) => (
                match d {
                    ..=180 => Severity::Low,
                    181..=365 => Severity::Medium,
                    _ => Severity::High,
                },
                format!("Kennwort zuletzt am {} geändert (vor {d} Tagen)", format_date(t)),
            ),
            _ => (Severity::Medium, "Kennwort nie gesetzt".to_owned()),
        };
        if no_aes {
            detail = format!("{detail}; {NO_AES}");
        }
        Outcome::Finding {
            severity,
            summary: format!("Das Kennwort von AZUREADSSOACC$ ist älter als {AZURE_SSO_MAX_AGE_DAYS} Tage."),
            affected: vec![AffectedObject::account(a, detail)],
        }
    }
}

// ---------------------------------------------------------------- HYG-013

pub struct NeverChangedPassword;

/// Grace period for a new user to log on and replace the initial password.
const INITIAL_PASSWORD_GRACE_DAYS: i64 = 30;

static HYG_013: CheckMeta = CheckMeta {
    id: "HYG-013",
    title: "Aktivierte Benutzer mit nie geändertem Initialkennwort",
    category: Category::AccountHygiene,
    rationale: "Steht pwdLastSet auf 0 („Kennwort bei nächster Anmeldung ändern“), hat sich der \
                Benutzer seit der Anlage nie angemeldet. Das Initialkennwort ist dem Anleger und \
                oft einem größeren Kreis bekannt oder folgt einem erratbaren Muster.",
    recommendation: "Konten ohne Bedarf deaktivieren oder löschen; für gebrauchte Konten ein \
                     neues Zufallskennwort vergeben und die Anmeldung erzwingen.",
    references: &[],
};

impl Check for NeverChangedPassword {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_013
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            if a.kind != AccountKind::User || !a.is_enabled() || a.pwd_last_set.is_some() {
                continue;
            }
            let Some(created) = a.when_created.map(|c| ctx.age_days(c)).filter(|&d| d > INITIAL_PASSWORD_GRACE_DAYS) else {
                continue;
            };
            let mut detail = format!("Kennwort nie geändert, angelegt vor {created} Tagen");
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
            summary: format!(
                "{} aktivierte Benutzer haben ihr Initialkennwort seit über {INITIAL_PASSWORD_GRACE_DAYS} Tagen nicht ersetzt.",
                affected.len()
            ),
            affected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::ForeignPrincipal;
    use crate::model::flags::uac;

    fn run(check: &dyn Check, snap: &crate::model::Snapshot) -> Outcome {
        let t = Thresholds::default();
        check.run(&Context::new(snap, &t))
    }

    fn sev(o: Outcome) -> Severity {
        match o {
            Outcome::Finding { severity, .. } => severity,
            other => panic!("Befund erwartet: {other:?}"),
        }
    }

    #[test]
    fn admin_sd_ex_mask() {
        let mut snap = base();
        assert_eq!(run(&AdminSdExMask, &snap), Outcome::Pass);
        snap.forest.ds_heuristics = Some("0000000".into());
        assert_eq!(run(&AdminSdExMask, &snap), Outcome::Pass);
        // 16th character = 9 -> Account Operators + Backup Operators
        snap.forest.ds_heuristics = Some("000000000000000900".into());
        let Outcome::Finding { severity, summary, .. } = run(&AdminSdExMask, &snap) else { panic!("Befund erwartet") };
        assert_eq!(severity, Severity::Medium);
        assert!(summary.contains("Account Operators") && summary.contains("Backup Operators"));
        assert!(!summary.contains("Print"));
    }

    #[test]
    fn azure_sso_password_age() {
        let mut snap = base();
        assert_eq!(run(&AzureSsoPassword, &snap), Outcome::Pass);
        let mut c = computer("AZUREADSSOACC", 4000);
        c.pwd_last_set = Some(days_ago(10));
        snap.accounts.push(c);
        let i = idx(&snap, "AZUREADSSOACC$");
        assert_eq!(sev(run(&AzureSsoPassword, &snap)), Severity::Low); // fresh, but no AES
        snap.accounts[i].supported_enc_types = Some(enc_types::AES_ANY);
        assert_eq!(run(&AzureSsoPassword, &snap), Outcome::Pass);
        snap.accounts[i].pwd_last_set = Some(days_ago(60));
        assert_eq!(sev(run(&AzureSsoPassword, &snap)), Severity::Low);
        snap.accounts[i].pwd_last_set = Some(days_ago(200));
        assert_eq!(sev(run(&AzureSsoPassword, &snap)), Severity::Medium);
        snap.accounts[i].pwd_last_set = Some(days_ago(400));
        assert_eq!(sev(run(&AzureSsoPassword, &snap)), Severity::High);
        // Not a real computer: no LAPS or inactivity finding.
        snap.accounts[i].last_logon_timestamp = Some(days_ago(400));
        for o in [run(&crate::checks::domain::LapsCoverage, &snap), run(&crate::checks::accounts::InactiveComputers, &snap)] {
            if let Outcome::Finding { affected, .. } = o {
                assert!(affected.iter().all(|a| a.name != "AZUREADSSOACC$"));
            }
        }
    }

    #[test]
    fn never_changed_password() {
        let mut snap = base();
        assert_eq!(run(&NeverChangedPassword, &snap), Outcome::Pass);
        let mut u = user("newbie", 4100);
        u.pwd_last_set = None;
        u.when_created = Some(days_ago(5));
        snap.accounts.push(u);
        assert_eq!(run(&NeverChangedPassword, &snap), Outcome::Pass); // still in grace period
        let i = idx(&snap, "newbie");
        snap.accounts[i].when_created = Some(days_ago(200));
        assert_eq!(sev(run(&NeverChangedPassword, &snap)), Severity::Low);
        let dn = snap.accounts[i].dn.clone();
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&dn]);
        assert_eq!(sev(run(&NeverChangedPassword, &snap)), Severity::Medium);
    }

    #[test]
    fn guest() {
        let mut snap = base();
        assert_eq!(run(&GuestEnabled, &snap), Outcome::Pass);
        let g = idx(&snap, "Guest");
        snap.accounts[g].uac &= !uac::ACCOUNTDISABLE;
        assert_eq!(sev(run(&GuestEnabled, &snap)), Severity::Medium);
    }

    #[test]
    fn description_keywords() {
        assert_eq!(password_keyword("Initial-Kennwort: Sommer2026!"), Some("kennwort"));
        assert_eq!(password_keyword("PW: abc"), Some("pw:"));
        assert_eq!(password_keyword("Drucker 2. OG"), None);
        let mut snap = base();
        assert_eq!(run(&PasswordInDescription, &snap), Outcome::Pass);
        let mut u = user("svc_backup", 3000);
        u.description = Some("Backup-Dienst, Passwort steht im Wiki".into());
        snap.accounts.push(u.clone());
        let Outcome::Finding { severity, affected, .. } = run(&PasswordInDescription, &snap) else {
            panic!("Befund erwartet")
        };
        assert_eq!(severity, Severity::Medium);
        // The secret text itself is not copied into the report.
        assert!(!affected[0].detail.contains("Wiki"));
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&u.dn]);
        assert_eq!(sev(run(&PasswordInDescription, &snap)), Severity::High);
    }

    #[test]
    fn primary_group() {
        let mut snap = base();
        assert_eq!(run(&UnusualPrimaryGroup, &snap), Outcome::Pass);
        let mut hidden = user("hidden", 3001);
        hidden.primary_group_rid = Some(wk::RID_DOMAIN_ADMINS);
        snap.accounts.push(hidden);
        assert_eq!(sev(run(&UnusualPrimaryGroup, &snap)), Severity::High);

        let mut snap = base();
        let mut fake_dc = computer("FAKEDC", 3002);
        fake_dc.primary_group_rid = Some(wk::RID_DOMAIN_CONTROLLERS);
        snap.accounts.push(fake_dc);
        assert_eq!(sev(run(&UnusualPrimaryGroup, &snap)), Severity::High);

        let mut snap = base();
        let mut odd = user("odd", 3003);
        odd.primary_group_rid = Some(1234);
        snap.accounts.push(odd);
        assert_eq!(sev(run(&UnusualPrimaryGroup, &snap)), Severity::Low);
    }

    #[test]
    fn pre_win2k() {
        let mut snap = base();
        assert!(matches!(run(&PreWindows2000Access, &snap), Outcome::NotApplicable(_)));
        let fsp = |s: &str| ForeignPrincipal {
            dn: format!("CN={s},CN=ForeignSecurityPrincipals,DC=corp,DC=example"),
            sid: s.parse().unwrap(),
        };
        let (auth, anon) = (fsp("S-1-5-11"), fsp("S-1-5-7"));
        snap.foreign_principals.extend([auth.clone(), anon.clone()]);
        snap.groups.push(group(
            "Pre-Windows 2000 Compatible Access",
            wk::builtin(wk::BUILTIN_PRE_WIN2K),
            &[&auth.dn],
        ));
        assert_eq!(sev(run(&PreWindows2000Access, &snap)), Severity::Low);
        let g = snap.groups.len() - 1;
        snap.groups[g].members.push(anon.dn.clone());
        assert_eq!(sev(run(&PreWindows2000Access, &snap)), Severity::High);
    }

    #[test]
    fn anonymous_ldap() {
        let mut snap = base();
        assert_eq!(run(&AnonymousLdap, &snap), Outcome::Pass);
        snap.forest.ds_heuristics = Some("0000000".into());
        assert_eq!(run(&AnonymousLdap, &snap), Outcome::Pass);
        snap.forest.ds_heuristics = Some("0000002".into());
        assert_eq!(sev(run(&AnonymousLdap, &snap)), Severity::High);
    }

    #[test]
    fn ds_heuristics_misc() {
        let mut snap = base();
        assert_eq!(run(&DsHeuristicsMisc, &snap), Outcome::Pass);
        snap.forest.ds_heuristics = Some("0000000".into());
        assert_eq!(run(&DsHeuristicsMisc, &snap), Outcome::Pass);
        snap.forest.ds_heuristics = Some("001".into());
        assert_eq!(sev(run(&DsHeuristicsMisc, &snap)), Severity::Low);
        snap.forest.ds_heuristics = Some("00000001".into());
        assert_eq!(sev(run(&DsHeuristicsMisc, &snap)), Severity::High);
        snap.forest.ds_heuristics = Some(format!("{}1", "0".repeat(20)));
        assert_eq!(sev(run(&DsHeuristicsMisc, &snap)), Severity::Medium);
        snap.forest.ds_heuristics = Some(format!("{}20", "0".repeat(27)));
        match run(&DsHeuristicsMisc, &snap) {
            Outcome::Finding { severity, affected, .. } => {
                assert_eq!(severity, Severity::Medium);
                assert_eq!(affected.len(), 2);
            }
            o => panic!("{o:?}"),
        }
        // enforcement (1) passes
        snap.forest.ds_heuristics = Some(format!("{}11", "0".repeat(27)));
        assert_eq!(run(&DsHeuristicsMisc, &snap), Outcome::Pass);
    }

    #[test]
    fn last_backup() {
        use crate::model::ReplMeta;
        let mut snap = base();
        assert!(matches!(run(&LastBackup, &snap), Outcome::NotApplicable(_)));
        snap.domain.backup_meta = Some(ReplMeta { version: 5, last_change: days_ago(2) });
        assert_eq!(run(&LastBackup, &snap), Outcome::Pass);
        snap.domain.backup_meta = Some(ReplMeta { version: 5, last_change: days_ago(30) });
        assert_eq!(sev(run(&LastBackup, &snap)), Severity::Medium);
        snap.domain.backup_meta = Some(ReplMeta { version: 1, last_change: days_ago(900) });
        let Outcome::Finding { affected, .. } = run(&LastBackup, &snap) else { panic!("Fund erwartet") };
        assert!(affected[0].detail.contains("nie gesichert"));
    }

    #[test]
    fn password_attributes() {
        let mut snap = base();
        assert_eq!(run(&PasswordAttributes, &snap), Outcome::Pass);
        let mut u = user("legacy", 4000);
        u.password_attributes = vec!["unixUserPassword".into()];
        snap.accounts.push(u);
        assert_eq!(sev(run(&PasswordAttributes, &snap)), Severity::Medium);
        let admin = idx(&snap, "Administrator");
        snap.accounts[admin].password_attributes = vec!["userPassword".into()];
        assert_eq!(sev(run(&PasswordAttributes, &snap)), Severity::High);
    }

    #[test]
    fn privileged_gmsa_readers() {
        use crate::model::Bytes;
        use crate::model::sd::{build, rights};
        let da = dom_sid().with_rid(wk::RID_DOMAIN_ADMINS);
        let web = dom_sid().with_rid(4101);
        let mut snap = base();
        let mut g = user("gmsa_sql$", 4100);
        g.kind = AccountKind::GroupManagedServiceAccount;
        g.gmsa_readers = Some(Bytes(build::sd(&da, &[build::allow(&web, rights::GENERIC_ALL)])));
        let dn = g.dn.clone();
        snap.accounts.push(g);
        snap.accounts.push(computer("WEB01", 4101));
        // Not privileged: ordinary gMSA delegation is fine.
        assert_eq!(run(&PrivilegedGmsaReaders, &snap), Outcome::Pass);

        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&dn]);
        let Outcome::Finding { severity, affected, .. } = run(&PrivilegedGmsaReaders, &snap) else {
            panic!("Fund erwartet")
        };
        assert_eq!(severity, Severity::Critical);
        assert!(affected[0].detail.contains("WEB01"));

        let i = idx(&snap, "gmsa_sql$");
        snap.accounts[i].gmsa_readers = None;
        assert!(matches!(run(&PrivilegedGmsaReaders, &snap), Outcome::NotApplicable(_)));
    }

    #[test]
    fn builtin_admin_used() {
        let mut snap = base();
        let a = idx(&snap, "Administrator");
        snap.accounts[a].last_logon_timestamp = Some(days_ago(200));
        assert_eq!(run(&BuiltinAdminUsed, &snap), Outcome::Pass);
        snap.accounts[a].last_logon_timestamp = Some(days_ago(3));
        assert_eq!(sev(run(&BuiltinAdminUsed, &snap)), Severity::Low);
    }

    #[test]
    fn smartcard_stale_hash() {
        let mut snap = base();
        let mut u = user("sc_user", 4200);
        u.uac |= uac::SMARTCARD_REQUIRED;
        u.pwd_last_set = Some(days_ago(30));
        snap.accounts.push(u);
        assert_eq!(run(&SmartcardStaleHash, &snap), Outcome::Pass);
        let i = idx(&snap, "sc_user");
        snap.accounts[i].pwd_last_set = Some(days_ago(800));
        assert_eq!(sev(run(&SmartcardStaleHash, &snap)), Severity::Medium);
        let a = idx(&snap, "Administrator");
        snap.accounts[a].uac |= uac::SMARTCARD_REQUIRED;
        snap.accounts[a].pwd_last_set = Some(days_ago(800));
        assert_eq!(sev(run(&SmartcardStaleHash, &snap)), Severity::High);
    }

    #[test]
    fn stale_dc_password() {
        let mut snap = base();
        let mut dc = computer("DC9", 4001);
        dc.uac = uac::SERVER_TRUST_ACCOUNT;
        dc.pwd_last_set = Some(days_ago(10));
        snap.accounts.push(dc);
        assert_eq!(run(&StaleDcPassword, &snap), Outcome::Pass);
        let i = idx(&snap, "DC9$");
        snap.accounts[i].pwd_last_set = Some(days_ago(200));
        assert_eq!(sev(run(&StaleDcPassword, &snap)), Severity::Medium);
    }
}
