//! Category "Gruppenrichtlinien (GPO/SYSVOL)": findings from the SYSVOL scan.

use super::acl::{Target, TargetObj, rights_outcome};
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};

const REF_MS14_025: &str = "https://learn.microsoft.com/de-de/security-updates/securitybulletins/2014/ms14-025";
const REF_SCRIPTS: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/manage/understand-sysvol";
const REF_GPO_ACL: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory";

const REF_SECURITY_OPTIONS: &str = "https://learn.microsoft.com/de-de/windows/security/threat-protection/security-policy-settings/security-options";

/// "Name {GUID}" if the GPO name is known, else the GUID.
fn gpo_label(ctx: &Context<'_>, guid: &str) -> String {
    ctx.snap
        .group_policy
        .as_ref()
        .and_then(|gp| gp.gpos.iter().find(|g| g.guid.eq_ignore_ascii_case(guid)))
        .and_then(|g| g.name.as_deref())
        .map_or_else(|| guid.to_owned(), |n| format!("{n} {guid}"))
}

// ---------------------------------------------------------------- GPO-003

pub struct ScriptPasswords;

static GPO_003: CheckMeta = CheckMeta {
    id: "GPO-003",
    title: "Mögliche Klartext-Kennwörter in Skripten auf SYSVOL/NETLOGON",
    category: Category::GroupPolicy,
    rationale: "Anmelde- und GPO-Skripte liegen in SYSVOL und sind für jeden Domänenbenutzer \
                lesbar. Kennwörter darin (net use /user:, ConvertTo-SecureString -AsPlainText, \
                Verbindungszeichenfolgen) sind damit für alle sichtbar.",
    recommendation: "Gemeldete Dateien prüfen; Kennwörter entfernen und ändern. Laufwerke ohne \
                     Kennwort per GPP zuordnen, Dienste über gMSA betreiben, Geheimnisse nicht in \
                     Skripten ablegen.",
    references: &[REF_SCRIPTS],
};

impl Check for ScriptPasswords {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_003
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(s) = &ctx.snap.sysvol else {
            return Outcome::NotApplicable("SYSVOL nicht geprüft (nicht erreichbar oder älterer Snapshot).".into());
        };
        if s.script_hints.is_empty() {
            return pass_unless_incomplete(ctx);
        }
        let affected = s
            .script_hints
            .iter()
            .map(|h| {
                // Policies\{GUID}\… → show the GPO name.
                let owner = h
                    .file
                    .strip_prefix("Policies\\")
                    .and_then(|r| r.split('\\').next())
                    .map_or_else(|| "NETLOGON".to_owned(), |g| gpo_label(ctx, g));
                AffectedObject::new(owner, h.file.clone(), format!("Muster: {} – Datei manuell prüfen", h.hints.join(", ")))
            })
            .collect::<Vec<_>>();
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!("{} Skripte in SYSVOL enthalten Muster, die auf Kennwörter hindeuten.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-004

pub struct UnsafeSecurityOptions;

static GPO_004: CheckMeta = CheckMeta {
    id: "GPO-004",
    title: "Unsichere Sicherheitsoptionen in GPOs der Domäne oder der Domain Controller",
    category: Category::GroupPolicy,
    rationale: "GPOs an der Domäne oder an „Domain Controllers“ legen fest, ob DCs NTLMv1/LM, \
                unsigniertes SMB/LDAP, anonyme Auflistung oder ungesicherte Netlogon-Kanäle \
                (Zerologon) zulassen. Ein ausdrücklich unsicherer Wert öffnet Relay-, Cracking- \
                und Enumerationsangriffe gegen die ganze Domäne.",
    recommendation: "Werte in der Default Domain Controllers Policy anheben: \
                     LAN-Manager-Authentifizierungsebene 5, „Keine LM-Hashes speichern“ aktiv, \
                     SMB-Signierung und LDAP-Signierung „erforderlich“, anonyme Aufzählung von \
                     SAM-Konten/Freigaben verbieten, Netlogon-Kanal signieren/versiegeln. Vorher \
                     per Überwachungsereignissen prüfen, welche Altgeräte betroffen sind.",
    references: &[REF_SECURITY_OPTIONS],
};

/// Severity and wording if `value` of the option is unsafe.
fn unsafe_option(name: &str, value: u32) -> Option<(Severity, &'static str)> {
    Some(match (name, value) {
        ("LmCompatibilityLevel", 0..=2) => (Severity::High, "LM- und NTLMv1-Antworten werden akzeptiert (Ebene < 3)"),
        ("LmCompatibilityLevel", 3..=4) => (Severity::Medium, "NTLMv1 wird weiterhin akzeptiert (Ebene < 5)"),
        ("NoLMHash", 0) => (Severity::Medium, "LM-Hashes werden gespeichert"),
        ("RestrictAnonymous", 0) => (Severity::Medium, "anonyme Auflistung von Freigaben/Konten nicht eingeschränkt"),
        ("RestrictAnonymousSAM", 0) => (Severity::Medium, "anonyme Auflistung von SAM-Konten erlaubt"),
        ("EveryoneIncludesAnonymous", 1) => (Severity::High, "„Jeder“ enthält anonyme Benutzer"),
        ("SmbServerSigning", 0) => (Severity::Medium, "SMB-Signierung nicht erforderlich"),
        ("LdapServerIntegrity", 0..=1) => (Severity::Medium, "LDAP-Signierung nicht erforderlich"),
        ("FullSecureChannelProtection", 0) => (Severity::High, "Zerologon-Erzwingung (sicherer Kanal) deaktiviert"),
        ("RequireSignOrSeal", 0) => (Severity::Medium, "Netlogon-Kanal muss nicht signiert/versiegelt sein"),
        ("LimitBlankPasswordUse", 0) => (Severity::Medium, "leere Kennwörter auch für Netzwerkanmeldungen nutzbar"),
        ("RecoveryConsoleAutoLogon", 1) => (Severity::Medium, "Wiederherstellungskonsole meldet ohne Kennwort als Administrator an"),
        ("LdapClientIntegrity", 0) => (Severity::Medium, "LDAP-Client signiert nicht"),
        _ => return None,
    })
}

impl Check for UnsafeSecurityOptions {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_004
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let (Some(s), Some(gp)) = (&ctx.snap.sysvol, &ctx.snap.group_policy) else {
            return Outcome::NotApplicable("SYSVOL oder GPO-Objekte nicht gelesen.".into());
        };
        let mut severity = Severity::Info;
        let mut affected = Vec::new();
        for set in &s.security_settings {
            let linked = gp.domain_links.iter().chain(&gp.dc_ou_links).any(|g| g.eq_ignore_ascii_case(&set.gpo));
            let Some((sev, text)) = linked.then(|| unsafe_option(&set.name, set.value)).flatten() else {
                continue;
            };
            severity = severity.min(sev);
            affected.push(AffectedObject::new(
                gpo_label(ctx, &set.gpo),
                format!("Policies\\{}\\Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf", set.gpo),
                format!("{} = {}: {text}", set.name, set.value),
            ));
        }
        if affected.is_empty() {
            return pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity,
            summary: format!("{} unsichere Sicherheitsoptionen sind per GPO erzwungen.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-026

pub struct LdapChannelBinding;

static GPO_026: CheckMeta = CheckMeta {
    id: "GPO-026",
    title: "LDAP Channel Binding auf den Domain Controllern nicht per GPO aktiviert",
    category: Category::GroupPolicy,
    rationale: "LDAPS schützt nicht vor Relay: Ohne Channel Binding lässt sich eine abgefangene \
                NTLM-Anmeldung an LDAPS eines DC weiterleiten, auch wenn LDAP-Signierung \
                erzwungen ist. Ausgewertet wird die Gruppenrichtlinie, nicht das Verhalten der DCs; \
                ein nur lokal in der Registry gesetzter Wert ist nicht sichtbar.",
    recommendation: "In der Default Domain Controllers Policy „Domänencontroller: Anforderungen an \
                     das LDAP-Serverkanal-Bindungstoken“ auf „Wenn unterstützt“, später „Immer“ \
                     setzen. Vorher die Ereignisse 3039 und 3040 im Protokoll „Directory Service“ \
                     auf inkompatible Clients prüfen.",
    references: &["https://support.microsoft.com/topic/2020-2023-and-2024-ldap-channel-binding-and-ldap-signing-requirements-for-windows-kb4520412-ef185fb8-00f7-167d-744c-f299a66fc00a"],
};

impl Check for LdapChannelBinding {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_026
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let (Some(s), Some(gp)) = (&ctx.snap.sysvol, &ctx.snap.group_policy) else {
            return Outcome::NotApplicable("SYSVOL oder GPO-Objekte nicht gelesen.".into());
        };
        if !s.client_policies {
            return Outcome::NotApplicable("Einstellung nicht erfasst (Snapshot aus Version 0.3.1 oder älter).".into());
        }
        let set_by = |links: &[String]| -> Vec<_> {
            s.security_settings
                .iter()
                .filter(|x| x.name == "LdapEnforceChannelBinding" && links.iter().any(|g| g.eq_ignore_ascii_case(&x.gpo)))
                .collect()
        };
        // Links on the Domain Controllers OU win over links on the domain.
        let mut settings = set_by(&gp.dc_ou_links);
        if settings.is_empty() {
            settings = set_by(&gp.domain_links);
        }
        let mut affected: Vec<_> = settings
            .iter()
            .filter(|x| x.value == 0)
            .map(|x| AffectedObject::new(gpo_label(ctx, &x.gpo), x.gpo.clone(), "LdapEnforceChannelBinding = 0: ausdrücklich abgeschaltet"))
            .collect();
        if settings.is_empty() {
            affected.push(AffectedObject::new("Domain Controllers", "", "LdapEnforceChannelBinding wird von keiner verknüpften GPO gesetzt"));
        }
        if affected.is_empty() {
            return pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: "LDAP Channel Binding wird auf den Domain Controllern nicht per GPO aktiviert.".into(),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-005

pub struct RiskyUserRights;

static GPO_005: CheckMeta = CheckMeta {
    id: "GPO-005",
    title: "Gefährliche Benutzerrechte in GPOs der Domäne oder der Domain Controller",
    category: Category::GroupPolicy,
    rationale: "Rechte wie Debug, Betriebssystem als Teil des Systems, Sichern/Wiederherstellen, \
                Treiber laden, Besitz übernehmen oder Delegierung aktivieren führen für ihre \
                Inhaber direkt zur Übernahme von DCs oder der Domäne. Das Recht zur lokalen oder \
                RDP-Anmeldung an DCs gehört nur Tier-0-Konten. Standardmäßig vergibt Windows diese \
                Rechte nur an Administratoren und einzelne Operator-Gruppen.",
    recommendation: "Zugewiesene Principals prüfen und entfernen, die nicht zu Tier 0 gehören. \
                     Für Anwendungen eigene Mitglieder-Server verwenden statt Rechte auf DCs zu \
                     vergeben. SeSyncAgentPrivilege sollte niemandem zugewiesen sein.",
    references: &[REF_SECURITY_OPTIONS],
};

/// True if the principal holds `right` in a default Windows setup.
fn right_is_expected(ctx: &Context<'_>, right: &str, principal: &str) -> bool {
    let strong = matches!(
        right,
        "SeDebugPrivilege" | "SeTcbPrivilege" | "SeTakeOwnershipPrivilege" | "SeEnableDelegationPrivilege"
    );
    match principal {
        _ if right == "SeSyncAgentPrivilege" => false,
        "S-1-5-32-544" | "S-1-5-18" | "S-1-5-9" => true,
        // Account/Server/Print/Backup Operators: default for logon, backup, driver rights only.
        "S-1-5-32-548" | "S-1-5-32-549" | "S-1-5-32-550" | "S-1-5-32-551" => !strong,
        // Only this domain's Domain Admins and the forest root's Enterprise Admins.
        p => p.parse::<crate::model::Sid>().is_ok_and(|s| {
            let root = ctx.snap.forest.root_domain_sid.as_ref().unwrap_or(&ctx.snap.domain.sid);
            s == ctx.snap.domain.sid.with_rid(512) || s == root.with_rid(519)
        }),
    }
}

/// "Passed" is only honest if every SYSVOL file could be read.
pub(super) fn pass_unless_incomplete(ctx: &Context<'_>) -> Outcome {
    if let Some(s) = &ctx.snap.sysvol
        && s.unreadable > 0
    {
        return Outcome::NotApplicable(format!(
            "{} Ordner/Dateien in SYSVOL nicht lesbar oder zu groß; Ergebnis wäre unvollständig.",
            s.unreadable
        ));
    }
    Outcome::Pass
}

impl Check for RiskyUserRights {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_005
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let (Some(s), Some(gp)) = (&ctx.snap.sysvol, &ctx.snap.group_policy) else {
            return Outcome::NotApplicable("SYSVOL oder GPO-Objekte nicht gelesen.".into());
        };
        let mut severity = Severity::Info;
        let mut affected = Vec::new();
        for r in s.privilege_rights.iter().filter(|r| !r.right.starts_with("SeDeny")) {
            if !gp.domain_links.iter().chain(&gp.dc_ou_links).any(|g| g.eq_ignore_ascii_case(&r.gpo)) {
                continue;
            }
            let sev = if r.right.ends_with("LogonRight") { Severity::Medium } else { Severity::High };
            for p in r.principals.iter().filter(|p| !right_is_expected(ctx, &r.right, p)) {
                let label = p
                    .parse::<crate::model::Sid>()
                    .ok()
                    .and_then(|sid| {
                        ctx.group_index_by_sid(&sid)
                            .and_then(|g| ctx.group(g).map(|g| g.sam.clone()))
                            .or_else(|| ctx.accounts().find(|(_, a)| a.sid == sid).map(|(_, a)| a.sam.clone()))
                    })
                    .map_or_else(|| p.clone(), |n| format!("{n} ({p})"));
                severity = severity.min(sev);
                affected.push(AffectedObject::new(
                    gpo_label(ctx, &r.gpo),
                    format!("Policies\\{}\\Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf", r.gpo),
                    format!("{} an {label}", r.right),
                ));
            }
        }
        if affected.is_empty() {
            return pass_unless_incomplete(ctx);
        }
        Outcome::Finding {
            severity,
            summary: format!("{} Rechtezuweisungen an nicht erwartete Principals in GPOs von Domäne/DCs.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- GPO-002

pub struct LinkedGpoRights;

static GPO_002: CheckMeta = CheckMeta {
    id: "GPO-002",
    title: "Änderungsrechte auf GPOs, die für Domäne oder Domain Controller gelten",
    category: Category::GroupPolicy,
    rationale: "Eine GPO, die an der Domäne oder an der OU „Domain Controllers“ verknüpft ist, \
                wirkt auf die DCs. Wer sie ändern darf (oder ihr Besitzer ist), kann dort z. B. per \
                geplanter Aufgabe Code als SYSTEM ausführen und übernimmt damit die Domäne.",
    recommendation: "Bearbeitungsrechte auf diesen GPOs nur Domain/Enterprise Admins geben; \
                     Besitzer auf Domain Admins setzen. Delegierte GPO-Verwaltung nur für GPOs, die \
                     nicht auf Tier-0-Systeme wirken.",
    references: &[REF_GPO_ACL],
};

impl Check for LinkedGpoRights {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_002
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(gp) = &ctx.snap.group_policy else {
            return Outcome::NotApplicable("Gruppenrichtlinienobjekte nicht erfasst.".into());
        };
        let targets: Vec<TargetObj<'_>> = gp
            .gpos
            .iter()
            .filter_map(|g| {
                let on_dc = gp.dc_ou_links.iter().any(|l| l.eq_ignore_ascii_case(&g.guid));
                let on_domain = gp.domain_links.iter().any(|l| l.eq_ignore_ascii_case(&g.guid));
                let scope = match (on_dc, on_domain) {
                    (true, true) => "Domäne + Domain Controllers",
                    (true, false) => "Domain Controllers",
                    (false, true) => "Domäne",
                    (false, false) => return None,
                };
                Some(TargetObj {
                    name: format!("GPO „{}“ ({scope})", g.name.as_deref().unwrap_or(&g.guid)),
                    dn: g.dn.clone(),
                    sid: None,
                    kind: Target::Gpo,
                    sd: g.security_descriptor.as_ref(),
                })
            })
            .collect();
        if targets.is_empty() {
            return Outcome::NotApplicable("Keine an Domäne oder Domain Controllers verknüpften GPOs gefunden.".into());
        }
        rights_outcome(ctx, &targets, Severity::Critical)
    }
}

// ---------------------------------------------------------------- GPO-001

pub struct GppPasswords;

static GPO_001: CheckMeta = CheckMeta {
    id: "GPO-001",
    title: "Kennwörter in Gruppenrichtlinien-Einstellungen (GPP cpassword)",
    category: Category::GroupPolicy,
    rationale: "Gruppenrichtlinien-Einstellungen (Lokale Benutzer, Dienste, Geplante Aufgaben, \
                Laufwerke …) konnten bis MS14-025 Kennwörter speichern. Sie liegen AES-verschlüsselt \
                in SYSVOL, der Schlüssel ist aber von Microsoft veröffentlicht: Jeder \
                Domänenbenutzer kann sie lesen und entschlüsseln. Das Update verhindert nur neue \
                Einträge, alte bleiben bestehen.",
    recommendation: "Betroffene XML-Dateien bzw. Einstellungen löschen und die enthaltenen Kennwörter \
                     sofort ändern – sie gelten als bekannt. Für lokale Administratorkennwörter \
                     Windows LAPS verwenden.",
    references: &[REF_MS14_025],
};

impl Check for GppPasswords {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_001
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(s) = &ctx.snap.sysvol else {
            return Outcome::NotApplicable("SYSVOL nicht geprüft (nicht erreichbar oder älterer Snapshot).".into());
        };
        if s.gpp_passwords.is_empty() {
            return pass_unless_incomplete(ctx);
        }
        let affected = s
            .gpp_passwords
            .iter()
            .map(|g| {
                let who = if g.accounts.is_empty() { "unbekannt".to_owned() } else { g.accounts.join(", ") };
                AffectedObject::new(
                    gpo_label(ctx, &g.gpo),
                    g.file.clone(),
                    format!("{} gespeicherte Kennwörter; Konten: {who}", g.entries),
                )
            })
            .collect::<Vec<_>>();
        Outcome::Finding {
            severity: Severity::Critical,
            summary: format!("{} GPP-Dateien in SYSVOL enthalten entschlüsselbare Kennwörter.", affected.len()),
            affected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::{GppPassword, Sysvol};

    #[test]
    fn gpp_passwords() {
        let t = Thresholds::default();
        let mut snap = base();
        assert!(matches!(GppPasswords.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));

        snap.sysvol = Some(Sysvol { files_scanned: 3, ..Default::default() });
        assert_eq!(GppPasswords.run(&Context::new(&snap, &t)), Outcome::Pass);

        snap.sysvol.as_mut().unwrap().gpp_passwords.push(GppPassword {
            gpo: "{GUID}".into(),
            file: "{GUID}\\Machine\\Preferences\\Groups\\Groups.xml".into(),
            entries: 1,
            accounts: vec!["Administrator".into()],
        });
        let Outcome::Finding { severity, affected, .. } = GppPasswords.run(&Context::new(&snap, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!(severity, Severity::Critical);
        assert!(affected[0].detail.contains("Administrator"));
    }

    #[test]
    fn script_passwords() {
        use crate::model::ScriptHint;
        let t = Thresholds::default();
        let mut snap = base();
        snap.sysvol = Some(Sysvol::default());
        assert_eq!(ScriptPasswords.run(&Context::new(&snap, &t)), Outcome::Pass);
        snap.sysvol.as_mut().unwrap().script_hints.push(ScriptHint {
            file: "scripts\\logon.bat".into(),
            hints: vec!["net use … /user:".into()],
        });
        let Outcome::Finding { severity, affected, .. } = ScriptPasswords.run(&Context::new(&snap, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!(severity, Severity::Medium);
        assert_eq!(affected[0].name, "NETLOGON");
    }

    #[test]
    fn unsafe_security_options() {
        use crate::model::{GroupPolicy, SecuritySetting};
        let t = Thresholds::default();
        let set = |gpo: &str, name: &str, value| SecuritySetting { gpo: gpo.into(), name: name.into(), value };
        let mut snap = base();
        assert!(matches!(UnsafeSecurityOptions.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));
        snap.group_policy = Some(GroupPolicy { dc_ou_links: vec!["{A}".into()], ..Default::default() });
        snap.sysvol = Some(Sysvol {
            security_settings: vec![
                set("{A}", "LmCompatibilityLevel", 5),
                set("{A}", "SmbServerSigning", 0),
                // unsafe, but the GPO is not linked to domain/DC OU
                set("{B}", "NoLMHash", 0),
            ],
            ..Default::default()
        });
        let Outcome::Finding { severity, affected, .. } = UnsafeSecurityOptions.run(&Context::new(&snap, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!((severity, affected.len()), (Severity::Medium, 1));
        snap.sysvol.as_mut().unwrap().security_settings.push(set("{a}", "LmCompatibilityLevel", 1));
        let Outcome::Finding { severity, affected, .. } = UnsafeSecurityOptions.run(&Context::new(&snap, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!((severity, affected.len()), (Severity::High, 2));
    }

    #[test]
    fn ldap_channel_binding() {
        use crate::model::{GroupPolicy, SecuritySetting};
        let t = Thresholds::default();
        let set = |gpo: &str, value| SecuritySetting { gpo: gpo.into(), name: "LdapEnforceChannelBinding".into(), value };
        let mut snap = base();
        snap.group_policy = Some(GroupPolicy { domain_links: vec!["{D}".into()], dc_ou_links: vec!["{A}".into()], ..Default::default() });
        snap.sysvol = Some(Sysvol::default()); // old snapshot
        assert!(matches!(LdapChannelBinding.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));
        let mut with = |settings| {
            snap.sysvol = Some(Sysvol { client_policies: true, security_settings: settings, ..Default::default() });
            LdapChannelBinding.run(&Context::new(&snap, &t))
        };
        assert!(matches!(with(vec![]), Outcome::Finding { severity: Severity::Medium, .. }));
        assert!(matches!(with(vec![set("{X}", 2)]), Outcome::Finding { .. })); // not linked
        assert!(matches!(with(vec![set("{a}", 0), set("{D}", 2)]), Outcome::Finding { .. })); // DC OU wins
        assert_eq!(with(vec![set("{a}", 1), set("{D}", 0)]), Outcome::Pass);
        assert_eq!(with(vec![set("{D}", 2)]), Outcome::Pass);
    }

    #[test]
    fn lm_level_4_unreadable_and_foreign_domain_admins() {
        use crate::model::{GroupPolicy, PrivilegeRight, SecuritySetting};
        let t = Thresholds::default();
        let mut snap = base();
        snap.group_policy = Some(GroupPolicy { dc_ou_links: vec!["{A}".into()], ..Default::default() });
        snap.sysvol = Some(Sysvol {
            security_settings: vec![SecuritySetting { gpo: "{A}".into(), name: "LmCompatibilityLevel".into(), value: 4 }],
            ..Default::default()
        });
        let Outcome::Finding { severity, .. } = UnsafeSecurityOptions.run(&Context::new(&snap, &t)) else { panic!("Fund erwartet") };
        assert_eq!(severity, Severity::Medium);
        // Domain Admins of ANOTHER domain must not count as expected.
        let foreign_da = "S-1-5-21-9-9-9-512".to_owned();
        let own_da = dom_sid().with_rid(512).to_string();
        snap.sysvol = Some(Sysvol {
            privilege_rights: vec![PrivilegeRight { gpo: "{A}".into(), right: "SeDebugPrivilege".into(), principals: vec![own_da, foreign_da] }],
            ..Default::default()
        });
        let Outcome::Finding { affected, .. } = RiskyUserRights.run(&Context::new(&snap, &t)) else { panic!("Fund erwartet") };
        assert_eq!(affected.len(), 1);
        // Unreadable SYSVOL parts: no clean "passed".
        snap.sysvol = Some(Sysvol { unreadable: 2, ..Default::default() });
        assert!(matches!(UnsafeSecurityOptions.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));
        assert!(matches!(RiskyUserRights.run(&Context::new(&snap, &t)), Outcome::NotApplicable(_)));
    }

    #[test]
    fn risky_user_rights() {
        use crate::model::{GroupPolicy, PrivilegeRight};
        let t = Thresholds::default();
        let right = |gpo: &str, r: &str, p: &[&str]| PrivilegeRight {
            gpo: gpo.into(),
            right: r.into(),
            principals: p.iter().map(|s| (*s).to_owned()).collect(),
        };
        let mut snap = base();
        snap.accounts.push(user("helpdesk", 5000));
        let hd = dom_sid().with_rid(5000).to_string();
        let da = dom_sid().with_rid(512).to_string();
        snap.group_policy = Some(GroupPolicy { dc_ou_links: vec!["{A}".into()], ..Default::default() });
        snap.sysvol = Some(Sysvol {
            privilege_rights: vec![
                right("{A}", "SeDebugPrivilege", &["S-1-5-32-544", &da]),
                right("{A}", "SeBackupPrivilege", &["S-1-5-32-551"]),
                right("{B}", "SeDebugPrivilege", &[&hd]), // not linked
            ],
            ..Default::default()
        });
        assert_eq!(RiskyUserRights.run(&Context::new(&snap, &t)), Outcome::Pass);
        let sys = snap.sysvol.as_mut().unwrap();
        sys.privilege_rights.push(right("{A}", "SeRemoteInteractiveLogonRight", &[&hd]));
        sys.privilege_rights.push(right("{A}", "SeSyncAgentPrivilege", &["S-1-5-32-544"]));
        let Outcome::Finding { severity, affected, .. } = RiskyUserRights.run(&Context::new(&snap, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!((severity, affected.len()), (Severity::High, 2));
        assert!(affected.iter().any(|a| a.detail.contains("helpdesk")));
    }

    #[test]
    fn linked_gpo_rights() {
        use crate::model::sd::{build, rights};
        use crate::model::sid::well_known as wk;
        use crate::model::{Bytes, Gpo, GroupPolicy};
        let t = Thresholds::default();
        let da = dom_sid().with_rid(wk::RID_DOMAIN_ADMINS);
        let helpdesk = dom_sid().with_rid(5000);
        let gpo = |guid: &str, sd: Vec<u8>| Gpo {
            guid: guid.into(),
            name: Some(format!("GPO {guid}")),
            dn: format!("CN={guid},CN=Policies,CN=System,DC=corp,DC=example"),
            security_descriptor: Some(Bytes(sd)),
        };
        let mut snap = base();
        snap.accounts.push(user("helpdesk", 5000));
        let clean = build::sd(&da, &[build::allow(&wk::authenticated_users(), rights::READ_PROP)]);
        let editable = build::sd(&da, &[build::allow(&helpdesk, rights::WRITE_PROP)]);
        let owned = build::sd(&helpdesk, &[]);
        snap.group_policy = Some(GroupPolicy {
            gpos: vec![gpo("{A}", clean), gpo("{B}", editable.clone()), gpo("{C}", owned), gpo("{D}", editable)],
            domain_links: vec!["{A}".into(), "{B}".into()],
            dc_ou_links: vec!["{C}".into()],
        });
        let Outcome::Finding { severity, affected, .. } = LinkedGpoRights.run(&Context::new(&snap, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!(severity, Severity::Critical);
        // {B} editable + {C} owned; {D} is not linked, {A} is clean.
        assert_eq!(affected.len(), 2);
        assert!(affected.iter().all(|a| a.name.contains("helpdesk")));
        assert!(affected.iter().any(|a| a.detail.contains("Besitzer")));
    }
}
