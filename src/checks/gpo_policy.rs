//! GPO-013..GPO-018: checks on GptTmpl.inf / audit.csv / GPP settings of GPOs
//! that are linked to the domain root or OU=Domain Controllers.

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::GpoSettings;

const REF_AUDIT: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations";
const REF_HARDEN: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory";

/// Settings of GPOs linked to the domain root or OU=Domain Controllers.
fn applied<'a>(ctx: &Context<'a>) -> Result<Vec<&'a GpoSettings>, Outcome> {
    let na = |m: &str| Err(Outcome::NotApplicable(m.into()));
    let (Some(s), Some(gp)) = (&ctx.snap.sysvol, &ctx.snap.group_policy) else {
        return na("SYSVOL oder GPO-Verknüpfungen nicht erfasst.");
    };
    if s.gpo_settings.is_empty() {
        return na("Keine GPO-Richtlinieneinstellungen erfasst (SYSVOL nicht lesbar oder älterer Snapshot).");
    }
    let linked = |g: &str| gp.domain_links.iter().chain(&gp.dc_ou_links).any(|l| l.eq_ignore_ascii_case(g));
    Ok(s.gpo_settings.iter().filter(|g| linked(&g.gpo)).collect())
}

fn label(ctx: &Context<'_>, guid: &str) -> String {
    ctx.snap
        .group_policy
        .as_ref()
        .and_then(|gp| gp.gpos.iter().find(|g| g.guid.eq_ignore_ascii_case(guid)))
        .and_then(|g| g.name.as_deref())
        .map_or_else(|| guid.to_owned(), |n| format!("{n} {guid}"))
}

/// Everyone, Authenticated Users, Users, Anonymous, Domain Users, Domain Computers (SID or name).
fn broad(p: &str) -> bool {
    // Unicode-aware: the list contains German names with umlauts.
    let p = p.trim().to_uppercase();
    if matches!(p.as_str(), "S-1-1-0" | "S-1-5-11" | "S-1-5-32-545" | "S-1-5-7") {
        return true;
    }
    if p.starts_with("S-1-5-21-") && (p.ends_with("-513") || p.ends_with("-515")) {
        return true;
    }
    let name = p.rsplit('\\').next().unwrap_or(&p);
    [
        "EVERYONE", "JEDER", "AUTHENTICATED USERS", "AUTHENTIFIZIERTE BENUTZER", "USERS", "BENUTZER",
        "DOMAIN USERS", "DOMÄNEN-BENUTZER", "DOMAIN COMPUTERS", "DOMÄNENCOMPUTER", "ANONYMOUS LOGON",
        "ANONYMOUS-ANMELDUNG",
    ]
    .contains(&name)
}

// ---------------------------------------------------------------- GPO-013

pub struct DcAuditPolicy;

static GPO_013: CheckMeta = CheckMeta {
    id: "GPO-013",
    title: "Erwartete Überwachungsrichtlinie auf Domain Controllern fehlt",
    category: Category::GroupPolicy,
    rationale: "Ohne Erfolgsüberwachung für Kerberos, Anmeldung, Konten- und Gruppenverwaltung, \
                Verzeichnisdienständerungen, Richtlinienänderungen und Prozesserstellung auf den \
                Domain Controllern sind Angriffe wie Kerberoasting, DCSync-Vorbereitung oder \
                Kontenmanipulation nachträglich kaum nachvollziehbar.",
    recommendation: "In einer an Domain Controllers verknüpften GPO unter „Erweiterte \
                     Überwachungsrichtlinienkonfiguration“ die gemeldeten Unterkategorien mindestens \
                     auf „Erfolg“ setzen (empfohlen: Erfolg und Fehler).",
    references: &[REF_AUDIT],
};

/// (subcategory GUID, name, legacy [Event Audit] key that covers it)
const EXPECTED_AUDIT: &[(&str, &str, &str)] = &[
    ("{0CCE9242-69AE-11D9-BED3-505054503030}", "Kerberos-Authentifizierungsdienst", "AuditAccountLogon"),
    ("{0CCE9240-69AE-11D9-BED3-505054503030}", "Kerberos-Dienstticketvorgänge", "AuditAccountLogon"),
    ("{0CCE9215-69AE-11D9-BED3-505054503030}", "Anmelden", "AuditLogonEvents"),
    ("{0CCE9216-69AE-11D9-BED3-505054503030}", "Abmelden", "AuditLogonEvents"),
    ("{0CCE921B-69AE-11D9-BED3-505054503030}", "Spezielle Anmeldung", "AuditLogonEvents"),
    ("{0CCE9235-69AE-11D9-BED3-505054503030}", "Benutzerkontenverwaltung", "AuditAccountManage"),
    ("{0CCE9236-69AE-11D9-BED3-505054503030}", "Computerkontenverwaltung", "AuditAccountManage"),
    ("{0CCE9237-69AE-11D9-BED3-505054503030}", "Sicherheitsgruppenverwaltung", "AuditAccountManage"),
    ("{0CCE923C-69AE-11D9-BED3-505054503030}", "Verzeichnisdienständerungen", "AuditDSAccess"),
    ("{0CCE922F-69AE-11D9-BED3-505054503030}", "Überwachungsrichtlinie ändern", "AuditPolicyChange"),
    ("{0CCE9228-69AE-11D9-BED3-505054503030}", "Wichtige Rechteverwendung", "AuditPrivilegeUse"),
    ("{0CCE922B-69AE-11D9-BED3-505054503030}", "Prozesserstellung", "AuditProcessTracking"),
    ("{0CCE922D-69AE-11D9-BED3-505054503030}", "DPAPI-Aktivität", "AuditProcessTracking"),
    ("{0CCE9211-69AE-11D9-BED3-505054503030}", "Erweiterung des Sicherheitssystems", "AuditSystemEvents"),
];

impl Check for DcAuditPolicy {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_013
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let gpos = match applied(ctx) {
            Ok(g) => g,
            Err(o) => return o,
        };
        // shortcut: union over all linked GPOs (no precedence/enforcement, legacy and advanced
        // merged), upgrade when RSoP-accurate evaluation is needed.
        let success = |guid: &str, legacy: &str| {
            gpos.iter().any(|g| {
                g.advanced_audit.iter().any(|(k, v)| k == guid && v & 1 != 0)
                    || g.event_audit.iter().any(|(k, v)| k.eq_ignore_ascii_case(legacy) && v & 1 != 0)
            })
        };
        let affected: Vec<_> = EXPECTED_AUDIT
            .iter()
            .filter(|(guid, _, legacy)| !success(guid, legacy))
            .map(|(guid, name, _)| AffectedObject::new(*name, *guid, "Erfolgsüberwachung nicht aktiviert"))
            .collect();
        if affected.is_empty() {
            return super::gpo::pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!(
                "{} von {} erwarteten Überwachungs-Unterkategorien sind für Domain Controller nicht aktiviert.",
                affected.len(),
                EXPECTED_AUDIT.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-014

pub struct RefusePasswordChange;

static GPO_014: CheckMeta = CheckMeta {
    id: "GPO-014",
    title: "Domain Controller lehnen Kennwortänderungen von Computerkonten ab",
    category: Category::GroupPolicy,
    rationale: "Ist RefusePasswordChange=1 gesetzt, rotieren Computerkonten ihr Kennwort nicht mehr. \
                Ein einmal erbeutetes Maschinenkennwort (und Silver Tickets daraus) bleibt dauerhaft \
                gültig.",
    recommendation: "Einstellung „Domänencontroller: Änderungen von Computerkontenkennwörtern \
                     ablehnen“ auf „Deaktiviert“ bzw. nicht konfiguriert setzen.",
    references: &[REF_HARDEN],
};

impl Check for RefusePasswordChange {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_014
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let gpos = match applied(ctx) {
            Ok(g) => g,
            Err(o) => return o,
        };
        let affected: Vec<_> = gpos
            .iter()
            .filter(|g| {
                g.registry.iter().any(|(k, v)| k.ends_with("\\refusepasswordchange") && v.split(',').nth(1).map(str::trim) == Some("1"))
            })
            .map(|g| AffectedObject::new(label(ctx, &g.gpo), g.gpo.clone(), "RefusePasswordChange=1"))
            .collect();
        if affected.is_empty() {
            return super::gpo::pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: Severity::High,
            summary: format!("{} GPOs verbieten Computerkonten-Kennwortänderungen auf Domain Controllern.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-015

pub struct NetSessionHardening;

static GPO_015: CheckMeta = CheckMeta {
    id: "GPO-015",
    title: "Auflistung von Netzwerksitzungen (NetSessionEnum) nicht eingeschränkt",
    category: Category::GroupPolicy,
    rationale: "Standardmäßig darf jeder authentifizierte Benutzer per NetSessionEnum aus der Ferne \
                sehen, wer an welchem Server angemeldet ist. Angreifer (z. B. mit BloodHound) \
                finden so Admin-Sitzungen für laterale Bewegung.",
    recommendation: "Per GPO den Registrywert SrvsvcSessionInfo unter \
                     HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\DefaultSecurity setzen \
                     (z. B. mit dem Skript NetCease), sodass nur Administratoren Sitzungen abfragen.",
    references: &[REF_HARDEN],
};

const SESSION_KEY: &str = "machine\\system\\currentcontrolset\\services\\lanmanserver\\defaultsecurity\\srvsvcsessioninfo";

impl Check for NetSessionHardening {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_015
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let gpos = match applied(ctx) {
            Ok(g) => g,
            Err(o) => return o,
        };
        if gpos.iter().any(|g| g.registry.iter().any(|(k, _)| k == SESSION_KEY)) {
            return super::gpo::pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: "Keine GPO an Domäne oder Domain Controllers setzt SrvsvcSessionInfo.".into(),
            affected: vec![AffectedObject::new(
                "Domäne / Domain Controllers",
                "SrvsvcSessionInfo",
                "Nicht gesetzt (Hinweis: Umsetzung per Skript oder GPP wird nicht erkannt)",
            )],
        }
    }
}

// ---------------------------------------------------------------- GPO-016

pub struct BroadGroupMembers;

static GPO_016: CheckMeta = CheckMeta {
    id: "GPO-016",
    title: "GPO fügt Jeder/Authentifizierte Benutzer/Domänen-Benutzer zu lokalen Gruppen hinzu",
    category: Category::GroupPolicy,
    rationale: "Eine GPO, die breite Gruppen in lokale Gruppen wie Administratoren oder Remotedesktop-\
                benutzer aufnimmt, gibt jedem Domänenbenutzer diese Rechte auf allen betroffenen \
                Computern – bei Domain Controllern auf der ganzen Domäne.",
    recommendation: "Mitgliedschaft in „Eingeschränkte Gruppen“ bzw. GPP „Lokale Benutzer und Gruppen“ \
                     auf konkrete, dafür vorgesehene Sicherheitsgruppen beschränken.",
    references: &[REF_HARDEN],
};

impl Check for BroadGroupMembers {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_016
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let gpos = match applied(ctx) {
            Ok(g) => g,
            Err(o) => return o,
        };
        let mut worst = Severity::High;
        let mut affected = Vec::new();
        for g in &gpos {
            for add in &g.group_adds {
                let grp = add.group.to_uppercase();
                // Users and Power Users: broad members are the Windows default.
                if matches!(grp.as_str(), "S-1-5-32-545" | "S-1-5-32-547") || grp.starts_with("USERS") || grp.starts_with("POWER USERS") || grp.starts_with("BENUTZER") {
                    continue;
                }
                let hits: Vec<&str> = add.members.iter().filter(|m| broad(m)).map(String::as_str).collect();
                if hits.is_empty() {
                    continue;
                }
                if grp == "S-1-5-32-544" || grp.starts_with("ADMINISTRATORS") || grp.starts_with("ADMINISTRATOREN") {
                    worst = Severity::Critical;
                }
                affected.push(AffectedObject::new(
                    label(ctx, &g.gpo),
                    add.group.clone(),
                    format!("{} → {} ({})", hits.join(", "), add.group, add.source),
                ));
            }
        }
        if affected.is_empty() {
            return super::gpo::pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: worst,
            summary: format!("{} GPO-Einstellungen nehmen breite Gruppen in lokale Gruppen auf.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-017

pub struct BroadPrivileges;

static GPO_017: CheckMeta = CheckMeta {
    id: "GPO-017",
    title: "GPO vergibt gefährliche Benutzerrechte an breite Gruppen",
    category: Category::GroupPolicy,
    rationale: "Rechte wie SeDebug, SeTcb, SeLoadDriver, SeBackup/SeRestore, SeTakeOwnership oder \
                SeImpersonate erlauben die Übernahme des Systems. An Jeder, Authentifizierte \
                Benutzer oder Domänen-Benutzer vergeben (ebenso lokale/Remote-Anmeldung auf Domain \
                Controllern) kann jeder Domänenbenutzer Rechte der Domäne erlangen.",
    recommendation: "Diese Rechte in den GPOs auf Administratoren bzw. die dafür vorgesehenen Dienstkonten \
                     und Gruppen beschränken; breite Gruppen entfernen.",
    references: &[REF_HARDEN],
};

impl Check for BroadPrivileges {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_017
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let gpos = match applied(ctx) {
            Ok(g) => g,
            Err(o) => return o,
        };
        let mut worst = Severity::High;
        let mut affected = Vec::new();
        for g in &gpos {
            for (right, who) in &g.privileges {
                let hits: Vec<&str> = who.iter().filter(|p| broad(p)).map(String::as_str).collect();
                if hits.is_empty() {
                    continue;
                }
                if !right.to_ascii_lowercase().ends_with("logonright") {
                    worst = Severity::Critical;
                }
                affected.push(AffectedObject::new(label(ctx, &g.gpo), right.clone(), format!("{right}: {}", hits.join(", "))));
            }
        }
        if affected.is_empty() {
            return super::gpo::pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: worst,
            summary: format!("{} Rechtezuweisungen in GPOs gehen an breite Gruppen.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-019

pub struct CredManTrustedCaller;

static GPO_019: CheckMeta = CheckMeta {
    id: "GPO-019",
    title: "Zugriff auf die Anmeldeinformationsverwaltung als vertrauenswürdiger Aufrufer vergeben",
    category: Category::GroupPolicy,
    rationale: "SeTrustedCredManAccessPrivilege erlaubt, gespeicherte Anmeldeinformationen anderer \
                Benutzer auszulesen. Windows vergibt es standardmäßig niemandem.",
    recommendation: "Die Rechtezuweisung in der GPO leeren.",
    references: &["https://learn.microsoft.com/de-de/windows/security/threat-protection/security-policy-settings/access-credential-manager-as-a-trusted-caller"],
};

impl Check for CredManTrustedCaller {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_019
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let gpos = match applied(ctx) {
            Ok(g) => g,
            Err(o) => return o,
        };
        let mut affected = Vec::new();
        for g in &gpos {
            for (right, who) in &g.privileges {
                if right.eq_ignore_ascii_case("setrustedcredmanaccessprivilege") && !who.is_empty() {
                    affected.push(AffectedObject::new(label(ctx, &g.gpo), String::new(), who.join(", ")));
                }
            }
        }
        if affected.is_empty() {
            return super::gpo::pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: Severity::High,
            summary: format!("{} GPOs vergeben SeTrustedCredManAccessPrivilege.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-018

pub struct ScriptExtensions;

static GPO_018: CheckMeta = CheckMeta {
    id: "GPO-018",
    title: "Skript-Dateiendungen werden nicht im Editor geöffnet (GPP Ordneroptionen)",
    category: Category::GroupPolicy,
    rationale: "Per Doppelklick öffnen .js, .vbs, .wsh & Co. standardmäßig den Windows Script Host und \
                führen Schadcode aus E-Mail-Anhängen aus. Eine GPP-Ordneroption, die diese Endungen \
                dem Editor zuordnet, entschärft diesen häufigen Infektionsweg.",
    recommendation: "Per GPP „Ordneroptionen > Öffnen mit“ die Endungen js, jse, vbs, vbe, vb, wsh und \
                     wsf dem Editor (notepad.exe) zuordnen.",
    references: &[REF_HARDEN],
};

const SCRIPT_EXT: &[&str] = &["js", "jse", "vbs", "vbe", "vb", "wsh", "wsf"];

impl Check for ScriptExtensions {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_018
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let gpos = match applied(ctx) {
            Ok(g) => g,
            Err(o) => return o,
        };
        // shortcut: only GPOs linked to domain/DC OU count; GPOs linked to other OUs also work,
        // upgrade when all gPLinks are collected.
        let missing: Vec<&str> = SCRIPT_EXT
            .iter()
            .copied()
            .filter(|e| !gpos.iter().any(|g| g.notepad_extensions.iter().any(|x| x == e)))
            .collect();
        if missing.is_empty() {
            return super::gpo::pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!("{} Skript-Endungen sind nicht dem Editor zugeordnet.", missing.len()),
            affected: vec![AffectedObject::new("Domäne", "FolderOptions.xml", format!("Nicht zugeordnet: {}", missing.join(", ")))],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::{GroupAdd, GroupPolicy, Snapshot, Sysvol};

    fn snap_with(settings: Vec<GpoSettings>) -> Snapshot {
        let mut snap = base();
        snap.group_policy = Some(GroupPolicy {
            gpos: vec![],
            domain_links: vec!["{A}".into()],
            dc_ou_links: vec!["{B}".into()],
        });
        snap.sysvol = Some(Sysvol { files_scanned: 1, gpo_settings: settings, ..Default::default() });
        snap
    }

    fn gs(gpo: &str) -> GpoSettings {
        GpoSettings { gpo: gpo.into(), ..Default::default() }
    }

    fn finding(o: Outcome) -> (Severity, Vec<AffectedObject>) {
        let Outcome::Finding { severity, affected, .. } = o else { panic!("Fund erwartet: {o:?}") };
        (severity, affected)
    }

    #[test]
    fn not_applicable_without_data() {
        let t = Thresholds::default();
        let snap = base();
        assert!(matches!(DcAuditPolicy.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));
        let snap = snap_with(vec![]);
        assert!(matches!(BroadPrivileges.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));
    }

    #[test]
    fn audit_policy_union_of_advanced_and_legacy() {
        let t = Thresholds::default();
        let mut g = gs("{B}");
        let mut other = gs("{X}"); // not linked: ignored
        other.event_audit = EXPECTED_AUDIT.iter().map(|e| (e.2.to_owned(), 3)).collect();
        let snap = snap_with(vec![g.clone(), other.clone()]);
        let (sev, aff) = finding(DcAuditPolicy.run(&Context::new(&snap, &t)));
        assert_eq!((sev, aff.len()), (Severity::Medium, EXPECTED_AUDIT.len()));

        g.event_audit = EXPECTED_AUDIT.iter().map(|e| (e.2.to_owned(), 1)).collect();
        assert_eq!(DcAuditPolicy.run(&Context::new(&snap_with(vec![g.clone()]), &t)), Outcome::Pass);

        // Advanced only, Kerberos service ticket with failure only.
        g.event_audit.clear();
        g.advanced_audit = EXPECTED_AUDIT.iter().map(|e| (e.0.to_owned(), 3)).collect();
        g.advanced_audit[1].1 = 2;
        let (_, aff) = finding(DcAuditPolicy.run(&Context::new(&snap_with(vec![g]), &t)));
        assert_eq!(aff.len(), 1);
        assert_eq!(aff[0].name, "Kerberos-Dienstticketvorgänge");
    }

    #[test]
    fn refuse_password_change() {
        let t = Thresholds::default();
        let key = "machine\\system\\currentcontrolset\\services\\netlogon\\parameters\\refusepasswordchange";
        let mut g = gs("{A}");
        g.registry.push((key.into(), "4,0".into()));
        assert_eq!(RefusePasswordChange.run(&Context::new(&snap_with(vec![g.clone()]), &t)), Outcome::Pass);
        g.registry[0].1 = "4,1".into();
        let (sev, aff) = finding(RefusePasswordChange.run(&Context::new(&snap_with(vec![g]), &t)));
        assert_eq!((sev, aff.len()), (Severity::High, 1));
    }

    #[test]
    fn net_session_hardening() {
        let t = Thresholds::default();
        let (sev, _) = finding(NetSessionHardening.run(&Context::new(&snap_with(vec![gs("{A}")]), &t)));
        assert_eq!(sev, Severity::Low);
        let mut g = gs("{B}");
        g.registry.push((SESSION_KEY.into(), "3,0100".into()));
        assert_eq!(NetSessionHardening.run(&Context::new(&snap_with(vec![g]), &t)), Outcome::Pass);
    }

    #[test]
    fn broad_group_members() {
        let t = Thresholds::default();
        let add = |group: &str, m: &str| GroupAdd { group: group.into(), members: vec![m.into()], source: "GptTmpl.inf".into() };
        let mut g = gs("{A}");
        g.group_adds = vec![add("S-1-5-32-545", "S-1-5-11"), add("S-1-5-32-544", "S-1-5-21-1-2-3-512"), add("S-1-5-32-555", "CORP\\Domain Users")];
        let (sev, aff) = finding(BroadGroupMembers.run(&Context::new(&snap_with(vec![g.clone()]), &t)));
        assert_eq!((sev, aff.len()), (Severity::High, 1));
        g.group_adds.push(add("S-1-5-32-544", "S-1-1-0"));
        let (sev, aff) = finding(BroadGroupMembers.run(&Context::new(&snap_with(vec![g]), &t)));
        assert_eq!((sev, aff.len()), (Severity::Critical, 2));
    }

    #[test]
    fn broad_privileges() {
        let t = Thresholds::default();
        let mut g = gs("{A}");
        g.privileges = vec![
            ("SeInteractiveLogonRight".into(), vec!["S-1-5-32-544".into(), "S-1-5-11".into()]),
            ("SeDebugPrivilege".into(), vec!["S-1-5-32-544".into()]),
        ];
        let (sev, aff) = finding(BroadPrivileges.run(&Context::new(&snap_with(vec![g.clone()]), &t)));
        assert_eq!((sev, aff.len()), (Severity::High, 1));
        g.privileges[1].1.push("S-1-5-21-1-2-3-513".into());
        let (sev, aff) = finding(BroadPrivileges.run(&Context::new(&snap_with(vec![g]), &t)));
        assert_eq!((sev, aff.len()), (Severity::Critical, 2));
    }

    #[test]
    fn script_extensions() {
        let t = Thresholds::default();
        let mut g = gs("{A}");
        g.notepad_extensions = SCRIPT_EXT.iter().take(5).map(|s| (*s).to_owned()).collect();
        let (_, aff) = finding(ScriptExtensions.run(&Context::new(&snap_with(vec![g.clone()]), &t)));
        assert!(aff[0].detail.contains("wsh") && aff[0].detail.contains("wsf"));
        g.notepad_extensions = SCRIPT_EXT.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(ScriptExtensions.run(&Context::new(&snap_with(vec![g]), &t)), Outcome::Pass);
    }

    #[test]
    fn broad_matches_lowercase_umlauts() {
        assert!(broad("Domänen-Benutzer"));
        assert!(broad(r"CORP\domänencomputer"));
    }
}
