//! GPO checks on Machine\Registry.pol of GPOs linked to the domain root or
//! OU=Domain Controllers (GPO-006..GPO-012). Reads only `Sysvol::policy_settings`.

use crate::collector::sysvol::SCRIPT_HOSTS;
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::{PolData, PolicySetting};

const REF_LLMNR: &str = "https://www.pingcastle.com/PingCastleFiles/ruleinfo/A-NoGPOLLMNR.html";
const REF_WSUS: &str = "https://learn.microsoft.com/de-de/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus";
const REF_PS_LOG: &str = "https://www.pingcastle.com/PingCastleFiles/ruleinfo/A-AuditPowershell.html";
const REF_ARMOR: &str = "https://www.pingcastle.com/PingCastleFiles/ruleinfo/S-KerberosArmoring.html";
const REF_HARDENED: &str = "https://learn.microsoft.com/de-de/security-updates/securitybulletins/2015/ms15-011";
const REF_DEFENDER: &str = "https://learn.microsoft.com/de-de/defender-endpoint/microsoft-defender-antivirus-windows";
const REF_GUEST: &str = "https://learn.microsoft.com/de-de/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3";

const K_DNS: &str = r"software\policies\microsoft\windows nt\dnsclient";
const K_WU: &str = r"software\policies\microsoft\windows\windowsupdate";
const K_PSLOG: &str = r"software\policies\microsoft\windows\powershell\scriptblocklogging";
const K_KDC: &str = r"software\microsoft\windows\currentversion\policies\system\kdc\parameters";
const K_DEF: &str = r"software\policies\microsoft\windows defender";
const K_DEF_RT: &str = r"software\policies\microsoft\windows defender\real-time protection";
const K_LANMAN: &str = r"software\policies\microsoft\windows\lanmanworkstation";
const K_HARDENED: &str = r"software\policies\microsoft\windows\networkprovider\hardenedpaths";

/// "Name {GUID}" if the GPO name is known, else the GUID.
pub(super) fn label(ctx: &Context<'_>, guid: &str) -> String {
    ctx.snap
        .group_policy
        .as_ref()
        .and_then(|gp| gp.gpos.iter().find(|g| g.guid.eq_ignore_ascii_case(guid)))
        .and_then(|g| g.name.as_deref())
        .map_or_else(|| guid.to_owned(), |n| format!("{n} {guid}"))
}

/// Whitelisted settings of GPOs linked to domain or Domain Controllers, or the
/// reason the check cannot judge. Links with flag "disabled" are already
/// dropped by the collector.
/// shortcut: GPO order/enforcement, security filtering, WMI filters and the
/// "computer configuration disabled" flag are ignored; upgrade when a false
/// positive is reported.
fn linked<'a>(ctx: &'a Context<'_>) -> Result<Vec<&'a PolicySetting>, Outcome> {
    let Some(s) = &ctx.snap.sysvol else {
        return Err(Outcome::NotApplicable("SYSVOL nicht geprüft (nicht erreichbar oder älterer Snapshot).".into()));
    };
    if s.pol_files == 0 {
        return Err(Outcome::NotApplicable("Keine Registry.pol gelesen (SYSVOL nicht lesbar oder älterer Snapshot).".into()));
    }
    let Some(gp) = &ctx.snap.group_policy else {
        return Err(Outcome::NotApplicable("Gruppenrichtlinienobjekte nicht erfasst.".into()));
    };
    let is_linked = |g: &str| gp.domain_links.iter().chain(&gp.dc_ou_links).any(|l| l.eq_ignore_ascii_case(g));
    Ok(s.policy_settings.iter().filter(|p| is_linked(&p.gpo)).collect())
}

fn dword(p: &PolicySetting) -> Option<u32> {
    match p.data {
        PolData::Dword(n) => Some(n),
        PolData::Text(_) => None,
    }
}

fn text(p: &PolicySetting) -> &str {
    match &p.data {
        PolData::Text(t) => t,
        PolData::Dword(_) => "",
    }
}

fn is(p: &PolicySetting, key: &str, value: &str) -> bool {
    p.key == key && p.value == value
}

/// Absence check: Pass if any linked setting satisfies `ok`, else one finding.
fn absence(ctx: &Context<'_>, key: &str, value: &str, ok: impl Fn(u32) -> bool, severity: Severity, summary: &str, detail: &str) -> Outcome {
    let settings = match linked(ctx) {
        Ok(s) => s,
        Err(o) => return o,
    };
    if settings.iter().any(|p| is(p, key, value) && dword(p).is_some_and(&ok)) {
        return super::gpo::pass_unless_incomplete(ctx);
    }
    Outcome::Finding {
        severity,
        summary: summary.into(),
        affected: vec![AffectedObject::new("Domäne / Domain Controllers", "", detail)],
    }
}

/// Presence check: one affected entry per matching linked setting.
fn presence(ctx: &Context<'_>, hit: impl Fn(&PolicySetting) -> Option<String>, severity: Severity, summary: impl Fn(usize) -> String) -> Outcome {
    let settings = match linked(ctx) {
        Ok(s) => s,
        Err(o) => return o,
    };
    let affected: Vec<_> = settings
        .iter()
        .filter_map(|p| hit(p).map(|d| AffectedObject::new(label(ctx, &p.gpo), p.gpo.clone(), d)))
        .collect();
    if affected.is_empty() {
        return super::gpo::pass_unless_incomplete(ctx);
    }
    Outcome::Finding { severity, summary: summary(affected.len()), affected }
}

// ---------------------------------------------------------------- GPO-006

pub struct LlmnrNotDisabled;

static GPO_006: CheckMeta = CheckMeta {
    id: "GPO-006",
    title: "LLMNR nicht per Gruppenrichtlinie deaktiviert",
    category: Category::GroupPolicy,
    rationale: "LLMNR ist in einer AD-Umgebung überflüssig (DNS ist Pflicht), lässt sich aber im \
                lokalen Netz fälschen: Ein Angreifer beantwortet Namensanfragen und erhält so \
                Net-NTLM-Hashes zum Knacken oder Weiterleiten (Responder).",
    recommendation: "GPO an der Domäne: Computerkonfiguration > Administrative Vorlagen > Netzwerk > \
                     DNS-Client > „Multicastnamensauflösung deaktivieren“ aktivieren \
                     (EnableMulticast = 0).",
    references: &[REF_LLMNR],
};

impl Check for LlmnrNotDisabled {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_006
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        absence(
            ctx,
            K_DNS,
            "enablemulticast",
            |v| v == 0,
            Severity::Low,
            "Keine an Domäne oder Domain Controllers verknüpfte GPO deaktiviert LLMNR.",
            "DNSClient\\EnableMulticast = 0 wird von keiner verknüpften GPO gesetzt",
        )
    }
}

// ---------------------------------------------------------------- GPO-007

pub struct WsusHttp;

static GPO_007: CheckMeta = CheckMeta {
    id: "GPO-007",
    title: "WSUS-Server per Gruppenrichtlinie über HTTP konfiguriert",
    category: Category::GroupPolicy,
    rationale: "Clients, die Updates von einem WSUS über http:// beziehen, lassen sich per \
                Man-in-the-Middle mit manipulierten Updates versorgen (WSUSpect) oder zu \
                NTLM-Relay-Zielen machen. Das kann zur Codeausführung als SYSTEM führen.",
    recommendation: "WSUS auf HTTPS (Port 8531) umstellen und in der GPO „Internen Microsoft \
                     Updatedienst angeben“ https://-URLs eintragen.",
    references: &[REF_WSUS],
};

impl Check for WsusHttp {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_007
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        presence(
            ctx,
            |p| {
                let url = text(p);
                (p.key == K_WU && (p.value == "wuserver" || p.value == "wustatusserver") && url.to_ascii_lowercase().starts_with("http://"))
                    .then(|| format!("{} = {url}", if p.value == "wuserver" { "WUServer" } else { "WUStatusServer" }))
            },
            Severity::Medium,
            |n| format!("{n} WSUS-Einstellungen verwenden unverschlüsseltes HTTP."),
        )
    }
}

// ---------------------------------------------------------------- GPO-008

pub struct PowerShellLogging;

static GPO_008: CheckMeta = CheckMeta {
    id: "GPO-008",
    title: "PowerShell-Skriptblockprotokollierung nicht per Gruppenrichtlinie aktiviert",
    category: Category::GroupPolicy,
    rationale: "Ohne Skriptblockprotokollierung (Ereignis 4104) hinterlassen PowerShell-Angriffe \
                kaum Spuren, auch verschleierter Code wird nicht im Klartext festgehalten.",
    recommendation: "GPO: Computerkonfiguration > Administrative Vorlagen > Windows-Komponenten > \
                     Windows PowerShell > „PowerShell-Skriptblockprotokollierung aktivieren“; \
                     Ereignisprotokoll per Weiterleitung zentral sammeln.",
    references: &[REF_PS_LOG],
};

impl Check for PowerShellLogging {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_008
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        absence(
            ctx,
            K_PSLOG,
            "enablescriptblocklogging",
            |v| v == 1,
            Severity::Low,
            "Keine verknüpfte GPO aktiviert die PowerShell-Skriptblockprotokollierung.",
            "ScriptBlockLogging\\EnableScriptBlockLogging = 1 wird von keiner verknüpften GPO gesetzt",
        )
    }
}

// ---------------------------------------------------------------- GPO-009

pub struct KerberosArmoring;

static GPO_009: CheckMeta = CheckMeta {
    id: "GPO-009",
    title: "Kerberos-Armoring (FAST) auf den Domain Controllern nicht aktiviert",
    category: Category::GroupPolicy,
    rationale: "Kerberos-Armoring schützt Vorauthentifizierung und Fehlermeldungen in einem \
                verschlüsselten Kanal; Offline-Angriffe auf mitgeschnittene AS-REQs (Kennwort-\
                Raten) werden erschwert. Ab Domänenfunktionsebene 2012 verfügbar.",
    recommendation: "GPO an Domain Controllers: „KDC-Unterstützung für Ansprüche, zusammengesetzte \
                     Authentifizierung und Kerberos-Absicherung“ auf „Unterstützt“ stellen und \
                     passend dazu den Kerberos-Client konfigurieren. Erst nach Test erzwingen.",
    references: &[REF_ARMOR],
};

impl Check for KerberosArmoring {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_009
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // 5 = Windows Server 2012
        if ctx.snap.domain.functional_level.is_none_or(|l| l < 5) {
            return Outcome::NotApplicable("Domänenfunktionsebene unter Windows Server 2012 oder unbekannt.".into());
        }
        absence(
            ctx,
            K_KDC,
            "enablecbacandarmor",
            |v| v >= 1,
            Severity::Low,
            "Keine verknüpfte GPO aktiviert Kerberos-Armoring auf den Domain Controllern.",
            "KDC\\Parameters\\EnableCbacAndArmor >= 1 wird von keiner verknüpften GPO gesetzt",
        )
    }
}

// ---------------------------------------------------------------- GPO-010

pub struct HardenedPaths;

static GPO_010: CheckMeta = CheckMeta {
    id: "GPO-010",
    title: "UNC Hardened Paths für SYSVOL/NETLOGON abgeschwächt",
    category: Category::GroupPolicy,
    rationale: "Seit MS15-011/MS15-014 verlangt Windows für \\\\*\\SYSVOL und \\\\*\\NETLOGON \
                gegenseitige Authentifizierung und Integrität. Setzt eine GPO diese Anforderungen \
                herab, können Angreifer im Netz Gruppenrichtlinien manipulieren (Man-in-the-Middle) \
                und Code auf Clients und DCs ausführen.",
    recommendation: "Überschreibungen unter „Gehärtete UNC-Pfade“ entfernen oder auf \
                     RequireMutualAuthentication=1, RequireIntegrity=1 setzen.",
    references: &[REF_HARDENED],
};

impl Check for HardenedPaths {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_010
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        presence(
            ctx,
            |p| {
                if p.key != K_HARDENED {
                    return None;
                }
                let v: String = text(p).to_ascii_lowercase().split_whitespace().collect();
                let missing: Vec<&str> = [("requiremutualauthentication=1", "gegenseitige Authentifizierung"), ("requireintegrity=1", "Integrität")]
                    .iter()
                    .filter(|(flag, _)| !v.contains(flag))
                    .map(|(_, n)| *n)
                    .collect();
                (!missing.is_empty()).then(|| format!("Pfad {}: nicht erzwungen: {}", p.value, missing.join(", ")))
            },
            Severity::Medium,
            |n| format!("{n} Hardened-Paths-Einträge für SYSVOL/NETLOGON verlangen nicht Authentifizierung und Integrität."),
        )
    }
}

// ---------------------------------------------------------------- GPO-011

pub struct DefenderDisabled;

static GPO_011: CheckMeta = CheckMeta {
    id: "GPO-011",
    title: "Microsoft Defender Antivirus per Gruppenrichtlinie deaktiviert",
    category: Category::GroupPolicy,
    rationale: "Eine GPO an der Domäne oder an den Domain Controllern, die Defender oder den \
                Echtzeitschutz abschaltet, nimmt DCs und Mitgliedsrechnern den Malware-Schutz, \
                sofern kein anderer Virenscanner ihn ersetzt.",
    recommendation: "Prüfen, ob ein anderer Virenscanner auf allen betroffenen Systemen aktiv ist; \
                     andernfalls DisableAntiSpyware/DisableRealtimeMonitoring entfernen. Für \
                     Ausnahmen Ausschlüsse statt Abschaltung nutzen.",
    references: &[REF_DEFENDER],
};

impl Check for DefenderDisabled {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_011
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        presence(
            ctx,
            |p| {
                let name = if is(p, K_DEF, "disableantispyware") {
                    "DisableAntiSpyware"
                } else if is(p, K_DEF_RT, "disablerealtimemonitoring") {
                    "DisableRealtimeMonitoring"
                } else {
                    return None;
                };
                (dword(p) == Some(1)).then(|| format!("{name} = 1"))
            },
            Severity::Medium,
            |n| format!("{n} Einstellungen schalten Microsoft Defender ab."),
        )
    }
}

// ---------------------------------------------------------------- GPO-012

pub struct InsecureGuestLogons;

static GPO_012: CheckMeta = CheckMeta {
    id: "GPO-012",
    title: "Unsichere Gastanmeldungen (SMB) per Gruppenrichtlinie erlaubt",
    category: Category::GroupPolicy,
    rationale: "Mit AllowInsecureGuestAuth = 1 verbinden sich Clients auch mit SMB-Servern, die \
                Gastzugriff ohne Authentifizierung, Signierung oder Verschlüsselung anbieten. \
                Das ermöglicht Man-in-the-Middle- und Spoofing-Angriffe auf Dateifreigaben.",
    recommendation: "„Unsichere Gastanmeldungen aktivieren“ auf „Deaktiviert“ bzw. nicht \
                     konfiguriert stellen; Freigaben ohne Authentifizierung ersetzen.",
    references: &[REF_GUEST],
};

impl Check for InsecureGuestLogons {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_012
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        presence(
            ctx,
            |p| (is(p, K_LANMAN, "allowinsecureguestauth") && dword(p) == Some(1)).then(|| "AllowInsecureGuestAuth = 1".to_owned()),
            Severity::Medium,
            |n| format!("{n} GPOs erlauben unsichere SMB-Gastanmeldungen."),
        )
    }
}

// ---------------------------------------------------------------- GPO-020

const K_ASR: &str = r"software\policies\microsoft\windows defender\windows defender exploit guard\asr\rules";
/// (rule GUID, short name) of the rules every Windows client should block.
const ASR_RULES: &[(&str, &str)] = &[
    ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Diebstahl aus LSASS"),
    ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Office startet Kindprozesse"),
    ("3b576869-a4ec-4529-8536-b80a7769e899", "Office erzeugt ausführbare Dateien"),
    ("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Office injiziert in Prozesse"),
    ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Ausführbare Inhalte aus E-Mails"),
    ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Verschleierte Skripte"),
    ("d3e037e1-3eb8-44c8-a917-57927947596d", "JS/VBS startet heruntergeladene Programme"),
];

pub struct AsrRules;

static GPO_020: CheckMeta = CheckMeta {
    id: "GPO-020",
    title: "Defender-ASR-Regeln nicht per Gruppenrichtlinie gesetzt",
    category: Category::GroupPolicy,
    rationale: "Die Regeln zur Verringerung der Angriffsfläche blockieren gängige Wege von Office- \
                und Skript-Malware. Geprüft werden alle GPOs, auch unverknüpfte.",
    recommendation: "Die Regeln per GPO auf „Blockieren“ setzen (erst im Überwachungsmodus testen). \
                     Wer ASR über Intune verwaltet, kann diesen Fund ignorieren.",
    references: &["https://learn.microsoft.com/de-de/defender-endpoint/attack-surface-reduction-rules-reference"],
};

impl Check for AsrRules {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_020
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        if let Err(o) = linked(ctx) {
            return o;
        }
        // Clients sit in OUs whose links are not collected, so every GPO counts.
        let settings = ctx.snap.sysvol.iter().flat_map(|s| &s.policy_settings);
        let active: Vec<&str> = settings
            // 1 = block, 6 = warn
            .filter(|p| p.key == K_ASR && matches!(text(p), "1" | "6"))
            .map(|p| p.value.as_str())
            .collect();
        let affected: Vec<_> = ASR_RULES
            .iter()
            .filter(|(guid, _)| !active.contains(guid))
            .map(|(guid, name)| AffectedObject::new((*name).to_owned(), String::new(), *guid))
            .collect();
        missing_anywhere(ctx, affected, "wichtige ASR-Regeln sind in keiner GPO aktiv.")
    }
}

/// Low finding if something is set in no GPO at all, unless SYSVOL was read incompletely.
fn missing_anywhere(ctx: &Context<'_>, affected: Vec<AffectedObject>, summary: &str) -> Outcome {
    if affected.is_empty() {
        return Outcome::Pass;
    }
    match super::gpo::pass_unless_incomplete(ctx) {
        Outcome::Pass => Outcome::Finding {
            severity: Severity::Low,
            summary: format!("{} {summary}", affected.len()),
            affected,
        },
        incomplete => incomplete,
    }
}

/// Settings of every GPO: clients sit in OUs whose links are not collected.
fn client_settings<'a>(ctx: &'a Context<'_>) -> Result<&'a [PolicySetting], Outcome> {
    linked(ctx)?;
    match &ctx.snap.sysvol {
        Some(s) if s.client_policies => Ok(&s.policy_settings),
        _ => Err(Outcome::NotApplicable("Einstellungen nicht erfasst (älterer Snapshot).".into())),
    }
}

// ---------------------------------------------------------------- GPO-021

pub struct WsusUserProxy;

static GPO_021: CheckMeta = CheckMeta {
    id: "GPO-021",
    title: "WSUS über HTTP darf den Proxy des Benutzers verwenden",
    category: Category::GroupPolicy,
    rationale: "Ein normaler Benutzer kann dann den Proxy setzen, die Updatesuche abfangen und \
                gefälschte Updates einschleusen, die als SYSTEM installiert werden.",
    recommendation: "WSUS auf HTTPS umstellen und „Benutzerproxy als Fallback“ deaktivieren.",
    references: &["https://learn.microsoft.com/de-de/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus"],
};

impl Check for WsusUserProxy {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_021
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let http = match linked(ctx) {
            Ok(s) => s.iter().any(|p| p.key == K_WU && p.value == "wuserver" && text(p).to_ascii_lowercase().starts_with("http://")),
            Err(o) => return o,
        };
        presence(
            ctx,
            |p| {
                (http && is(p, K_WU, "setproxybehaviorforupdatedetection") && dword(p) == Some(1))
                    .then(|| "SetProxyBehaviorForUpdateDetection = 1".to_owned())
            },
            Severity::High,
            |n| format!("{n} GPOs erlauben den Benutzerproxy bei WSUS über HTTP."),
        )
    }
}

// ---------------------------------------------------------------- GPO-023

const K_FW: &str = r"software\policies\microsoft\windowsfirewall\firewallrules";

pub struct ScriptHostFirewall;

static GPO_023: CheckMeta = CheckMeta {
    id: "GPO-023",
    title: "Skript-Programme dürfen ungehindert ins Internet",
    category: Category::GroupPolicy,
    rationale: "Schadskripte laden ihren Code oft über wscript, mshta oder cscript nach. Eine \
                ausgehende Firewall-Regel unterbricht das. Geprüft werden alle GPOs, auch unverknüpfte.",
    recommendation: "Per GPO ausgehende Blockierregeln für diese Programme anlegen, mindestens für \
                     Adressen außerhalb des internen Netzes. Vorher Anmeldeskripte testen.",
    references: &["https://learn.microsoft.com/de-de/windows/security/operating-system-security/network-security/windows-firewall/"],
};

impl Check for ScriptHostFirewall {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_023
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let settings = match client_settings(ctx) {
            Ok(s) => s,
            Err(o) => return o,
        };
        let affected = SCRIPT_HOSTS
            .iter()
            .filter(|h| !settings.iter().any(|p| is(p, K_FW, h)))
            .map(|h| AffectedObject::new((*h).to_owned(), String::new(), "keine aktive ausgehende Blockierregel"))
            .collect();
        missing_anywhere(ctx, affected, "Skript-Programme werden von keiner GPO-Firewallregel blockiert.")
    }
}

// ---------------------------------------------------------------- GPO-024

const K_TS: &str = r"software\policies\microsoft\windows nt\terminal services";

pub struct RemoteDesktopLimits;

static GPO_024: CheckMeta = CheckMeta {
    id: "GPO-024",
    title: "Remotedesktop ohne Zeitlimits oder mit Druckerumleitung",
    category: Category::GroupPolicy,
    rationale: "Getrennte und untätige Sitzungen bleiben sonst unbegrenzt bestehen; ein Angreifer mit \
                Adminrechten auf dem Server kann sie übernehmen oder Anmeldedaten auslesen. Geprüft \
                werden die Computereinstellungen aller GPOs, auch unverknüpfter.",
    recommendation: "GPO: Computerkonfiguration > Administrative Vorlagen > Windows-Komponenten > \
                     Remotedesktopdienste: Limits für getrennte und Leerlaufsitzungen setzen und die \
                     Druckerumleitung deaktivieren, wo sie nicht gebraucht wird.",
    references: &["https://learn.microsoft.com/de-de/windows/client-management/mdm/policy-csp-admx-terminalserver"],
};

impl Check for RemoteDesktopLimits {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_024
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let settings = match client_settings(ctx) {
            Ok(s) => s,
            Err(o) => return o,
        };
        // Time limits: 0 = never.
        let affected = [
            ("maxdisconnectiontime", "Zeitlimit für getrennte Sitzungen"),
            ("maxidletime", "Zeitlimit für Leerlaufsitzungen"),
            ("fdisablecpm", "Druckerumleitung deaktiviert"),
        ]
        .iter()
        .filter(|(v, _)| !settings.iter().any(|p| is(p, K_TS, v) && dword(p).is_some_and(|n| n > 0)))
        .map(|(_, name)| AffectedObject::new((*name).to_owned(), String::new(), "in keiner GPO gesetzt"))
        .collect();
        missing_anywhere(ctx, affected, "empfohlene Remotedesktop-Einstellungen fehlen.")
    }
}

// ---------------------------------------------------------------- GPO-025

const K_KRB: &str = r"software\microsoft\windows\currentversion\policies\system\kerberos\parameters";

pub struct ClientArmoring;

static GPO_025: CheckMeta = CheckMeta {
    id: "GPO-025",
    title: "Kerberos-Armoring (FAST) auf den Clients nicht aktiviert",
    category: Category::GroupPolicy,
    rationale: "Armoring schützt die Kerberos-Vorauthentifizierung vor Offline-Angriffen, wirkt aber \
                nur, wenn DCs (GPO-009) und Clients es unterstützen. Geprüft werden alle GPOs, auch \
                unverknüpfte.",
    recommendation: "GPO: Computerkonfiguration > Administrative Vorlagen > System > Kerberos > \
                     „Kerberos-Clientunterstützung für Ansprüche, Verbundauthentifizierung und \
                     Kerberos-Schutz“ aktivieren.",
    references: &[REF_ARMOR],
};

impl Check for ClientArmoring {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_025
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // 5 = Windows Server 2012
        if ctx.snap.domain.functional_level.is_some_and(|l| l < 5) {
            return Outcome::NotApplicable("Domänenfunktionsebene unter Windows Server 2012.".into());
        }
        let settings = match client_settings(ctx) {
            Ok(s) => s,
            Err(o) => return o,
        };
        let on = settings.iter().any(|p| is(p, K_KRB, "enablecbacandarmor") && dword(p) == Some(1));
        let missing = AffectedObject::new("Clients", "", "Kerberos\\Parameters\\EnableCbacAndArmor = 1 in keiner GPO gesetzt");
        missing_anywhere(ctx, if on { vec![] } else { vec![missing] }, "Einstellung für Kerberos-Armoring auf Clients fehlt.")
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::{GroupPolicy, Sysvol};

    fn set(gpo: &str, key: &str, value: &str, data: PolData) -> PolicySetting {
        PolicySetting { gpo: gpo.into(), key: key.into(), value: value.into(), data }
    }

    /// Snapshot with {A} linked to the domain, {B} to Domain Controllers, {C} unlinked.
    fn snap_with(settings: Vec<PolicySetting>) -> crate::model::Snapshot {
        let mut snap = base();
        snap.group_policy = Some(GroupPolicy { gpos: vec![], domain_links: vec!["{A}".into()], dc_ou_links: vec!["{b}".into()] });
        snap.sysvol = Some(Sysvol { pol_files: 3, policy_settings: settings, ..Default::default() });
        snap
    }

    fn run(c: &dyn Check, snap: &crate::model::Snapshot) -> Outcome {
        c.run(&Context::new(snap, &Thresholds::default()))
    }

    #[test]
    fn not_applicable_without_data() {
        let mut snap = base();
        assert!(matches!(run(&LlmnrNotDisabled, &snap), Outcome::NotApplicable(_)));
        snap = snap_with(vec![]);
        snap.sysvol.as_mut().unwrap().pol_files = 0; // old snapshot
        assert!(matches!(run(&LlmnrNotDisabled, &snap), Outcome::NotApplicable(_)));
        snap.sysvol.as_mut().unwrap().pol_files = 1;
        snap.group_policy = None;
        assert!(matches!(run(&WsusHttp, &snap), Outcome::NotApplicable(_)));
    }

    #[test]
    fn llmnr() {
        let mut snap = snap_with(vec![]);
        let Outcome::Finding { severity, affected, .. } = run(&LlmnrNotDisabled, &snap) else { panic!("Fund erwartet") };
        assert_eq!(severity, Severity::Low);
        assert_eq!(affected.len(), 1);
        // set to 1 (enabled) or only in an unlinked GPO: still a finding
        snap.sysvol.as_mut().unwrap().policy_settings = vec![
            set("{A}", K_DNS, "enablemulticast", PolData::Dword(1)),
            set("{C}", K_DNS, "enablemulticast", PolData::Dword(0)),
        ];
        assert!(matches!(run(&LlmnrNotDisabled, &snap), Outcome::Finding { .. }));
        snap.sysvol.as_mut().unwrap().policy_settings.push(set("{B}", K_DNS, "enablemulticast", PolData::Dword(0)));
        assert_eq!(run(&LlmnrNotDisabled, &snap), Outcome::Pass);
    }

    #[test]
    fn wsus_http() {
        let mut snap = snap_with(vec![
            set("{A}", K_WU, "wuserver", PolData::Text("https://wsus:8531".into())),
            set("{C}", K_WU, "wuserver", PolData::Text("http://old".into())),
        ]);
        assert_eq!(run(&WsusHttp, &snap), Outcome::Pass);
        snap.sysvol.as_mut().unwrap().policy_settings.push(set("{A}", K_WU, "wustatusserver", PolData::Text("HTTP://wsus:8530".into())));
        let Outcome::Finding { affected, .. } = run(&WsusHttp, &snap) else { panic!("Fund erwartet") };
        assert_eq!(affected.len(), 1);
        assert!(affected[0].detail.contains("WUStatusServer"));
    }

    #[test]
    fn powershell_logging() {
        let mut snap = snap_with(vec![set("{A}", K_PSLOG, "enablescriptblocklogging", PolData::Dword(0))]);
        assert!(matches!(run(&PowerShellLogging, &snap), Outcome::Finding { severity: Severity::Low, .. }));
        snap.sysvol.as_mut().unwrap().policy_settings[0].data = PolData::Dword(1);
        assert_eq!(run(&PowerShellLogging, &snap), Outcome::Pass);
    }

    #[test]
    fn kerberos_armoring() {
        let mut snap = snap_with(vec![]);
        assert!(matches!(run(&KerberosArmoring, &snap), Outcome::Finding { .. }));
        snap.domain.functional_level = Some(4); // 2008 R2
        assert!(matches!(run(&KerberosArmoring, &snap), Outcome::NotApplicable(_)));
        snap.domain.functional_level = Some(7);
        snap.sysvol.as_mut().unwrap().policy_settings.push(set("{B}", K_KDC, "enablecbacandarmor", PolData::Dword(1)));
        assert_eq!(run(&KerberosArmoring, &snap), Outcome::Pass);
    }

    #[test]
    fn hardened_paths() {
        let strong = "RequireMutualAuthentication=1, RequireIntegrity=1";
        let mut snap = snap_with(vec![
            set("{A}", K_HARDENED, r"\\*\sysvol", PolData::Text(strong.into())),
            set("{A}", K_HARDENED, r"\\*\netlogon", PolData::Text("RequireMutualAuthentication=1,RequireIntegrity=1,RequirePrivacy=1".into())),
        ]);
        assert_eq!(run(&HardenedPaths, &snap), Outcome::Pass);
        snap.sysvol.as_mut().unwrap().policy_settings.push(set("{b}", K_HARDENED, r"\\*\netlogon", PolData::Text("RequireMutualAuthentication=0,RequireIntegrity=1".into())));
        let Outcome::Finding { severity, affected, .. } = run(&HardenedPaths, &snap) else { panic!("Fund erwartet") };
        assert_eq!(severity, Severity::Medium);
        assert_eq!(affected.len(), 1);
        assert!(affected[0].detail.contains("Authentifizierung") && !affected[0].detail.contains("Integrität"));
    }

    #[test]
    fn defender_and_guest() {
        let mut snap = snap_with(vec![
            set("{A}", K_DEF, "disableantispyware", PolData::Dword(0)),
            set("{A}", K_DEF_RT, "disablerealtimemonitoring", PolData::Dword(0)),
            set("{A}", K_LANMAN, "allowinsecureguestauth", PolData::Dword(0)),
        ]);
        assert_eq!(run(&DefenderDisabled, &snap), Outcome::Pass);
        assert_eq!(run(&InsecureGuestLogons, &snap), Outcome::Pass);
        let s = &mut snap.sysvol.as_mut().unwrap().policy_settings;
        s[1].data = PolData::Dword(1);
        s[2].data = PolData::Dword(1);
        let Outcome::Finding { affected, .. } = run(&DefenderDisabled, &snap) else { panic!("Fund erwartet") };
        assert!(affected[0].detail.starts_with("DisableRealtimeMonitoring"));
        assert!(matches!(run(&InsecureGuestLogons, &snap), Outcome::Finding { severity: Severity::Medium, .. }));
    }

    #[test]
    fn asr_and_wsus_proxy() {
        let snap = snap_with(vec![]);
        assert!(matches!(run(&AsrRules, &snap), Outcome::Finding { .. }));
        let all = ASR_RULES.iter().map(|(g, _)| set("{C}", K_ASR, g, PolData::Text("1".into()))).collect();
        assert_eq!(run(&AsrRules, &snap_with(all)), Outcome::Pass);

        let proxy = set("{A}", K_WU, "setproxybehaviorforupdatedetection", PolData::Dword(1));
        assert_eq!(run(&WsusUserProxy, &snap_with(vec![proxy.clone()])), Outcome::Pass);
        let url = set("{A}", K_WU, "wuserver", PolData::Text("http://wsus:8530".into()));
        assert!(matches!(run(&WsusUserProxy, &snap_with(vec![proxy, url])), Outcome::Finding { .. }));
    }

    #[test]
    fn client_policies() {
        let checks: [&dyn Check; 3] = [&ScriptHostFirewall, &RemoteDesktopLimits, &ClientArmoring];
        let mut snap = snap_with(vec![]);
        snap.domain.functional_level = Some(7);
        for c in checks {
            assert!(matches!(run(c, &snap), Outcome::NotApplicable(_))); // old snapshot
        }
        snap.sysvol.as_mut().unwrap().client_policies = true;
        for c in checks {
            assert!(matches!(run(c, &snap), Outcome::Finding { severity: Severity::Low, .. }));
        }
        let mut all: Vec<_> = SCRIPT_HOSTS.iter().map(|h| set("{C}", K_FW, h, PolData::Text("block".into()))).collect();
        all.extend(["maxdisconnectiontime", "maxidletime", "fdisablecpm"].map(|v| set("{C}", K_TS, v, PolData::Dword(1))));
        all.push(set("{C}", K_KRB, "enablecbacandarmor", PolData::Dword(1)));
        snap.sysvol.as_mut().unwrap().policy_settings = all;
        for c in checks {
            assert_eq!(run(c, &snap), Outcome::Pass);
        }
        // 0 = no limit
        for p in &mut snap.sysvol.as_mut().unwrap().policy_settings {
            p.data = PolData::Dword(0);
        }
        assert!(matches!(run(&RemoteDesktopLimits, &snap), Outcome::Finding { .. }));
    }
}
