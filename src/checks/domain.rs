//! Category "Domänenkonfiguration".

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::flags::{functional_level_name, trust_attributes as ta, trust_direction, trust_type};
use crate::model::sid::well_known::RID_DOMAIN_ADMINS;
use crate::model::{Account, AccountKind, AdInterval, PasswordPolicy, Trust};

const REF_PWD_POLICY: &str = "https://learn.microsoft.com/de-de/windows/security/threat-protection/security-policy-settings/password-policy";
const REF_FGPP: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/get-started/adac/fine-grained-password-policies";
const REF_MAQ: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain";
const REF_FL: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/active-directory-functional-levels";
const REF_RECYCLE: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#ad_recycle_bin_mgmt";
const REF_LAPS: &str = "https://learn.microsoft.com/de-de/windows-server/identity/laps/laps-overview";
const REF_TRUSTS: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/sid-history-and-sid-filtering";

/// Weaknesses of a password policy (domain default or PSO).
fn policy_weaknesses(p: &PasswordPolicy) -> Vec<(Severity, String)> {
    let mut out = Vec::new();
    if let Some(len) = p.min_length {
        if len < 8 {
            out.push((Severity::High, format!("Mindestlänge {len}")));
        } else if len < 12 {
            out.push((Severity::Medium, format!("Mindestlänge {len} (< 12)")));
        }
    }
    if p.complexity == Some(false) && p.min_length.is_none_or(|l| l < 14) {
        out.push((Severity::Medium, "Komplexität deaktiviert".into()));
    }
    if p.reversible_encryption == Some(true) {
        out.push((Severity::High, "umkehrbare Verschlüsselung aktiviert".into()));
    }
    if p.lockout_threshold == Some(0) {
        out.push((Severity::Medium, "keine Kontosperrung (Schwelle 0)".into()));
    }
    if let Some(h) = p.history_length.filter(|&h| h < 12) {
        out.push((Severity::Low, format!("Kennwortchronik nur {h}")));
    }
    out
}

fn worst(items: &[(Severity, String)]) -> Option<Severity> {
    items.iter().map(|(s, _)| *s).min()
}

fn describe(p: &PasswordPolicy) -> String {
    let n = |v: Option<u32>| v.map_or("?".to_owned(), |x| x.to_string());
    let age = |v: Option<AdInterval>| match v {
        Some(AdInterval::Never) | Some(AdInterval::Seconds(0)) => "nie".to_owned(),
        Some(i) => format!("{} Tage", i.days().unwrap_or(0)),
        None => "?".to_owned(),
    };
    format!(
        "Länge {}, Komplexität {}, Chronik {}, max. Alter {}, Sperre nach {} Versuchen",
        n(p.min_length),
        p.complexity.map_or("?", |c| if c { "an" } else { "aus" }),
        n(p.history_length),
        age(p.max_age),
        n(p.lockout_threshold)
    )
}

// ---------------------------------------------------------------- DOM-001

pub struct DefaultPasswordPolicy;

static DOM_001: CheckMeta = CheckMeta {
    id: "DOM-001",
    title: "Standard-Kennwortrichtlinie der Domäne",
    category: Category::DomainConfiguration,
    rationale: "Kurze Kennwörter ohne Kontosperrung sind per Password Spraying und Offline-Cracking \
                schnell zu brechen. Umkehrbare Verschlüsselung legt alle Kennwörter faktisch im \
                Klartext ab.",
    recommendation: "Mindestlänge ≥ 12 (besser 14+, Passphrasen), Kontosperrung (z. B. 10 Versuche / \
                     15 Minuten), Kennwortchronik 24, keine umkehrbare Verschlüsselung. Strengere \
                     Werte für Admins per FGPP. Ergänzend: Abgleich gegen kompromittierte Kennwörter.",
    references: &[REF_PWD_POLICY],
};

impl Check for DefaultPasswordPolicy {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_001
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let p = &ctx.snap.domain.password_policy;
        let w = policy_weaknesses(p);
        let Some(severity) = worst(&w) else {
            return Outcome::Pass;
        };
        Outcome::Finding {
            severity,
            summary: format!("Schwächen: {}. Aktuell: {}.",
                w.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("; "),
                describe(p)),
            affected: vec![AffectedObject::new(
                "Default Domain Policy",
                ctx.snap.domain.dn.clone(),
                describe(p),
            )],
        }
    }
}

// ---------------------------------------------------------------- DOM-002

pub struct FineGrainedPolicies;

static DOM_002: CheckMeta = CheckMeta {
    id: "DOM-002",
    title: "Fine-Grained Password Policies (FGPP)",
    category: Category::DomainConfiguration,
    rationale: "FGPPs überschreiben die Standardrichtlinie für einzelne Benutzer und Gruppen. Eine \
                schwache FGPP – oft für Dienst- oder Altanwendungskonten angelegt – unterläuft die \
                Domänenrichtlinie genau bei den Konten, die selten geändert werden.",
    recommendation: "FGPPs nur strenger als die Standardrichtlinie gestalten (z. B. für Admins \
                     ≥ 16 Zeichen). Schwache FGPPs entfernen oder anheben; Zuordnungen prüfen.",
    references: &[REF_FGPP],
};

/// PSOs are readable by Domain Admins only, so an empty list is conclusive just for them.
fn collected_by_domain_admin(ctx: &Context<'_>) -> bool {
    let who = ctx.snap.collected_as.trim_start_matches("u:");
    let Some((domain, sam)) = who.split_once('\\') else {
        return false;
    };
    let own_domain = ctx.snap.domain.netbios_name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(domain));
    let admins = ctx.snap.domain.sid.with_rid(RID_DOMAIN_ADMINS);
    own_domain
        && ctx.group_index_by_sid(&admins).is_some_and(|g| {
            let members = ctx.members_recursive(g).accounts;
            ctx.accounts().any(|(i, a)| a.sam.eq_ignore_ascii_case(sam) && members.contains(&i))
        })
}

impl Check for FineGrainedPolicies {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_002
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let psos = &ctx.snap.fine_grained_policies;
        if psos.is_empty() {
            // A failed query leaves a warning with this label (see collector).
            let query_failed = ctx.snap.warnings.iter().any(|w| w.contains("Fine-Grained Password Policies"));
            if !query_failed && collected_by_domain_admin(ctx) {
                return Outcome::NotApplicable(
                    "Keine FGPP vorhanden (als Domain Admin geprüft); es gilt nur die Standardrichtlinie.".into(),
                );
            }
            return Outcome::NotApplicable(
                "Keine FGPP sichtbar (nicht vorhanden oder ohne Leserecht – PSOs sind \
                 standardmäßig nur für Domain Admins lesbar)."
                    .into(),
            );
        }
        let mut severity: Option<Severity> = None;
        let mut affected = Vec::new();
        for pso in psos {
            let w = policy_weaknesses(&pso.policy);
            let Some(s) = worst(&w) else {
                continue;
            };
            severity = Some(severity.map_or(s, |c| c.min(s)));
            affected.push(AffectedObject::new(
                pso.name.clone(),
                pso.dn.clone(),
                format!(
                    "Rang {}; gilt für {} Objekte; {}",
                    pso.precedence.map_or("?".to_owned(), |p| p.to_string()),
                    pso.applies_to.len(),
                    w.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("; ")
                ),
            ));
        }
        match severity {
            None => Outcome::Pass,
            Some(severity) => Outcome::Finding {
                severity,
                summary: format!("{} von {} FGPPs mit Schwächen.", affected.len(), psos.len()),
                affected,
            },
        }
    }
}

// ---------------------------------------------------------------- DOM-003

pub struct MachineAccountQuota;

static DOM_003: CheckMeta = CheckMeta {
    id: "DOM-003",
    title: "ms-DS-MachineAccountQuota > 0",
    category: Category::DomainConfiguration,
    rationale: "Standardmäßig darf jeder authentifizierte Benutzer bis zu 10 Computerkonten \
                anlegen. Angreifer nutzen das als Baustein für RBCD-, Kerberos-Relay- und \
                AD-CS-Angriffe (z. B. noPac, KrbRelayUp).",
    recommendation: "ms-DS-MachineAccountQuota auf 0 setzen und Domänenbeitritte über delegierte \
                     Rechte auf Ziel-OUs bzw. vorab angelegte Computerobjekte regeln.",
    references: &[REF_MAQ],
};

impl Check for MachineAccountQuota {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_003
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        match ctx.snap.domain.machine_account_quota {
            None => Outcome::NotApplicable("Attribut nicht lesbar.".into()),
            Some(q) if q <= 0 => Outcome::Pass,
            Some(q) => Outcome::Finding {
                severity: Severity::Medium,
                summary: format!("Jeder Benutzer darf {q} Computerkonten anlegen."),
                affected: vec![AffectedObject::new(
                    ctx.snap.domain.dns_name.clone(),
                    ctx.snap.domain.dn.clone(),
                    format!("ms-DS-MachineAccountQuota = {q}"),
                )],
            },
        }
    }
}

// ---------------------------------------------------------------- DOM-004

pub struct FunctionalLevels;

static DOM_004: CheckMeta = CheckMeta {
    id: "DOM-004",
    title: "Funktionsebene von Domäne und Gesamtstruktur",
    category: Category::DomainConfiguration,
    rationale: "Niedrige Funktionsebenen deaktivieren Schutzmechanismen: Die DC-seitigen \
                Einschränkungen von Protected Users und Authentication Policies erfordern \
                mindestens Windows Server 2012 R2. Alte Ebenen deuten zudem auf veraltete DCs hin.",
    recommendation: "Alle DCs auf unterstützte Versionen bringen und Domänen- und \
                     Gesamtstrukturfunktionsebene mindestens auf Windows Server 2016 anheben.",
    references: &[REF_FL],
};

impl Check for FunctionalLevels {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_004
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let levels = [
            ("Domäne", ctx.snap.domain.functional_level, ctx.snap.domain.dn.clone()),
            ("Gesamtstruktur", ctx.snap.forest.functional_level, ctx.snap.forest.root_domain_dn.clone()),
        ];
        let mut severity: Option<Severity> = None;
        let mut affected = Vec::new();
        for (what, level, dn) in levels {
            let Some(l) = level else { continue };
            let s = match l {
                0..=5 => Severity::Medium,
                6 => Severity::Low,
                _ => continue,
            };
            severity = Some(severity.map_or(s, |c| c.min(s)));
            affected.push(AffectedObject::new(
                what,
                dn,
                format!("{} ({l})", functional_level_name(l)),
            ));
        }
        match severity {
            None => Outcome::Pass,
            Some(severity) => Outcome::Finding {
                severity,
                summary: "Funktionsebene unter Windows Server 2016.".into(),
                affected,
            },
        }
    }
}

// ---------------------------------------------------------------- DOM-005

pub struct RecycleBin;

static DOM_005: CheckMeta = CheckMeta {
    id: "DOM-005",
    title: "AD-Papierkorb",
    category: Category::DomainConfiguration,
    rationale: "Ohne AD-Papierkorb lassen sich versehentlich oder böswillig gelöschte Objekte nur \
                unvollständig (ohne Attribute und Gruppenmitgliedschaften) oder per autoritativer \
                Wiederherstellung aus der Sicherung zurückholen.",
    recommendation: "AD-Papierkorb aktivieren (Enable-ADOptionalFeature 'Recycle Bin Feature'). \
                     Die Aktivierung ist nicht umkehrbar und erfordert Funktionsebene 2008 R2.",
    references: &[REF_RECYCLE],
};

impl Check for RecycleBin {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_005
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        match ctx.snap.forest.recycle_bin_enabled {
            Some(true) => Outcome::Pass,
            None => Outcome::NotApplicable("Status nicht ermittelbar.".into()),
            Some(false) => Outcome::Finding {
                severity: Severity::Low,
                summary: "Der AD-Papierkorb ist nicht aktiviert.".into(),
                affected: vec![AffectedObject::new(
                    ctx.snap.forest.root_domain_dns.clone(),
                    ctx.snap.forest.configuration_dn.clone(),
                    "Recycle Bin Feature nicht aktiviert",
                )],
            },
        }
    }
}

// ---------------------------------------------------------------- DOM-006

pub struct LapsCoverage;

static DOM_006: CheckMeta = CheckMeta {
    id: "DOM-006",
    title: "LAPS-Abdeckung",
    category: Category::DomainConfiguration,
    rationale: "Ohne LAPS haben lokale Administratorkonten oft auf vielen Systemen dasselbe \
                Kennwort. Ein einziger kompromittierter Rechner erlaubt dann Pass-the-Hash auf \
                alle anderen (laterale Bewegung).",
    recommendation: "Windows LAPS (in Windows integriert ab April 2023) per GPO/Intune auf allen \
                     Clients und Mitgliedsservern aktivieren; Legacy-LAPS ablösen. Leserechte auf \
                     die Kennwortattribute auf Helpdesk/Tier-Admins beschränken.",
    references: &[REF_LAPS],
};

/// Windows writes operatingSystem when joining; NAS, Linux and vCenter accounts cannot use LAPS.
fn is_windows(a: &Account) -> bool {
    a.operating_system.as_deref().is_some_and(|os| {
        let os = os.to_ascii_lowercase();
        os.contains("windows") || os.contains("hyper-v")
    })
}

impl Check for LapsCoverage {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_006
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let f = &ctx.snap.forest;
        let (candidates, others): (Vec<_>, Vec<_>) = ctx
            .accounts()
            .filter(|(_, a)| {
                a.kind == AccountKind::Computer && a.is_enabled() && !a.is_domain_controller() && !a.is_entra_sso()
            })
            .partition(|(_, a)| {
                is_windows(a) || a.legacy_laps_expiration.is_some() || a.windows_laps_expiration.is_some()
            });
        if candidates.is_empty() {
            return Outcome::NotApplicable("Keine aktivierten Windows-Computer außer DCs.".into());
        }
        if !f.legacy_laps_schema && !f.windows_laps_schema {
            return Outcome::Finding {
                severity: Severity::High,
                summary: format!(
                    "Kein LAPS-Schema vorhanden – keiner der {} Computer nutzt LAPS.",
                    candidates.len()
                ),
                affected: vec![AffectedObject::new(
                    ctx.snap.forest.root_domain_dns.clone(),
                    ctx.snap.forest.schema_dn.clone(),
                    "Schema ohne ms-Mcs-AdmPwdExpirationTime und msLAPS-PasswordExpirationTime",
                )],
            };
        }
        let mut legacy = 0usize;
        let mut windows = 0usize;
        let mut affected = Vec::new();
        for (_, a) in &candidates {
            let l = a.legacy_laps_expiration.is_some();
            let w = a.windows_laps_expiration.is_some();
            legacy += usize::from(l);
            windows += usize::from(w);
            if !l && !w {
                affected.push(AffectedObject::account(
                    a,
                    a.operating_system.clone().unwrap_or_default(),
                ));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        let total = candidates.len();
        let pct = affected.len() * 100 / total;
        let severity = match pct {
            51.. => Severity::High,
            11..=50 => Severity::Medium,
            _ => Severity::Low,
        };
        let skipped = match others.len() {
            0 => String::new(),
            n => format!(" Nicht gezählt, da kein Windows-Betriebssystem eingetragen: {n}."),
        };
        Outcome::Finding {
            severity,
            summary: format!(
                "{} von {total} aktivierten Windows-Computern ({pct} %) ohne LAPS-Kennwort \
                 (Windows LAPS: {windows}, Legacy-LAPS: {legacy}).{skipped} Hinweis: Ist das Lesen des \
                 Ablaufdatums für das verwendete Konto eingeschränkt, erscheinen Computer \
                 fälschlich ohne LAPS.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-007

pub struct Trusts;

static DOM_007: CheckMeta = CheckMeta {
    id: "DOM-007",
    title: "Vertrauensstellungen (Trusts)",
    category: Category::DomainConfiguration,
    rationale: "Über Trusts können Konten der Partnerdomäne auf Ressourcen zugreifen. Ohne \
                SID-Filterung kann ein Administrator der Partnerdomäne über gefälschte \
                sIDHistory-Einträge Rechte in dieser Domäne erlangen. Ohne selektive \
                Authentifizierung dürfen sich alle Partnerkonten an allen Systemen anmelden.",
    recommendation: "Nicht mehr benötigte Trusts entfernen. SID-Filterung (Quarantäne) auf \
                     externen Trusts aktiv lassen; bei Forest-Trusts kein „TreatAsExternal“/\
                     SID-History ohne Migrationsbedarf. Selektive Authentifizierung für fremde \
                     Organisationen nutzen, AES für Trust-Schlüssel.",
    references: &[REF_TRUSTS],
};

fn trust_assessment(t: &Trust) -> (Severity, Vec<String>) {
    let attr = |f: u32| t.attributes & f != 0;
    let mut notes = Vec::new();
    let dir = match t.direction {
        trust_direction::INBOUND => "eingehend",
        trust_direction::OUTBOUND => "ausgehend",
        trust_direction::BIDIRECTIONAL => "bidirektional",
        _ => "deaktiviert",
    };
    let kind = if attr(ta::WITHIN_FOREST) {
        "innerhalb der Gesamtstruktur"
    } else if attr(ta::FOREST_TRANSITIVE) {
        "Forest-Trust"
    } else if t.trust_type == trust_type::MIT {
        "MIT-Kerberos-Realm"
    } else {
        "extern"
    };
    notes.push(format!("{kind}, {dir}"));
    let mut sev = Severity::Info;
    // Filtering protects this domain when it trusts the partner (outbound).
    let we_trust = t.direction & trust_direction::OUTBOUND != 0;
    if we_trust && !attr(ta::WITHIN_FOREST) && t.trust_type != trust_type::MIT {
        if attr(ta::FOREST_TRANSITIVE) {
            if attr(ta::TREAT_AS_EXTERNAL) {
                sev = sev.min(Severity::Medium);
                notes.push("TreatAsExternal: SID-History aus Partner-Forest erlaubt".into());
            }
        } else if !attr(ta::QUARANTINED_DOMAIN) {
            sev = sev.min(Severity::High);
            notes.push("SID-Filterung (Quarantäne) deaktiviert".into());
        }
        if !attr(ta::CROSS_ORGANIZATION) {
            sev = sev.min(Severity::Low);
            notes.push("keine selektive Authentifizierung".into());
        }
    }
    if t.direction != trust_direction::DISABLED
        && !attr(ta::WITHIN_FOREST)
        && attr(ta::USES_RC4_ENCRYPTION)
        && !attr(ta::USES_AES_KEYS)
    {
        sev = sev.min(Severity::Low);
        notes.push("RC4 für Trust-Schlüssel".into());
    }
    (sev, notes)
}

impl Check for Trusts {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_007
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let trusts = &ctx.snap.trusts;
        if trusts.is_empty() {
            return Outcome::Pass;
        }
        let mut severity = Severity::Info;
        let mut affected = Vec::new();
        for t in trusts {
            let (s, notes) = trust_assessment(t);
            severity = severity.min(s);
            let sid = t.sid.as_ref().map_or_else(String::new, |s| format!("; SID {s}"));
            affected.push(AffectedObject::new(
                t.partner.clone(),
                String::new(),
                format!("{}{sid}", notes.join("; ")),
            ));
        }
        Outcome::Finding {
            severity,
            summary: format!("{} Vertrauensstellungen.", trusts.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-013

pub struct DefaultContainers;

static DOM_013: CheckMeta = CheckMeta {
    id: "DOM-013",
    title: "Neue Computer und Benutzer landen in den Standardcontainern",
    category: Category::DomainConfiguration,
    rationale: "Solange redircmp/redirusr nicht ausgeführt wurden, entstehen neue Computer in \
                CN=Computers und neue Benutzer in CN=Users. An Container lassen sich keine GPOs \
                verknüpfen: neue Geräte erhalten daher weder Härtung noch LAPS oder Firewall-\
                Regeln, bis jemand sie verschiebt – und per Maschinenkonto-Kontingent angelegte \
                Computer bleiben dort unbemerkt.",
    recommendation: "Mit redircmp.exe bzw. redirusr.exe je eine OU mit passenden GPOs als \
                     Standardziel festlegen.",
    references: &["https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/redirect-users-computers-containers"],
};

impl Check for DefaultContainers {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_013
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let dom = &ctx.snap.domain.dn;
        let Some(ou) = ctx.snap.org_units.as_ref().filter(|o| o.default_computers_dn.is_some() || o.default_users_dn.is_some()) else {
            return Outcome::NotApplicable("wellKnownObjects nicht gelesen.".into());
        };
        let mut affected = Vec::new();
        for (dn, default, what) in [
            (&ou.default_computers_dn, format!("CN=Computers,{dom}"), "Computer"),
            (&ou.default_users_dn, format!("CN=Users,{dom}"), "Benutzer"),
        ] {
            if dn.as_deref().is_some_and(|d| d.eq_ignore_ascii_case(&default)) {
                affected.push(AffectedObject::new(default.clone(), default, format!("Standardziel für neue {what}")));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!("{} Standardcontainer nehmen neue Objekte auf, ohne dass GPOs greifen.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-014

pub struct UnprotectedOus;

/// The report lists at most this many OUs; the summary carries the total.
const MAX_LISTED_OUS: usize = 50;

static DOM_014: CheckMeta = CheckMeta {
    id: "DOM-014",
    title: "Organisationseinheiten ohne Schutz vor versehentlichem Löschen",
    category: Category::DomainConfiguration,
    rationale: "Ohne die Sperre „Objekt vor versehentlichem Löschen schützen“ kann eine einzige \
                Fehlbedienung oder ein Skript eine OU samt Konten, Gruppen und GPO-Verknüpfungen \
                entfernen. Auch Angreifer löschen gezielt Strukturen, um die Wiederherstellung \
                zu erschweren.",
    recommendation: "Schutz für alle OUs setzen, z. B. Get-ADOrganizationalUnit -Filter * | \
                     Set-ADObject -ProtectedFromAccidentalDeletion $true. Der AD-Papierkorb \
                     (DOM-005) ergänzt, ersetzt den Schutz aber nicht.",
    references: &["https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-"],
};

impl Check for UnprotectedOus {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_014
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(ou) = &ctx.snap.org_units else {
            return Outcome::NotApplicable("Organisationseinheiten nicht gelesen.".into());
        };
        let unprotected: Vec<_> = ou.ous.iter().filter(|o| o.protected == Some(false)).collect();
        if unprotected.is_empty() {
            return Outcome::Pass;
        }
        let affected = unprotected
            .iter()
            .take(MAX_LISTED_OUS)
            .map(|o| AffectedObject::new(o.dn.split(',').next().unwrap_or(&o.dn), o.dn.clone(), "kein Löschschutz"))
            .collect();
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!(
                "{} von {} Organisationseinheiten sind nicht vor versehentlichem Löschen geschützt{}.",
                unprotected.len(),
                ou.ous.len(),
                if unprotected.len() > MAX_LISTED_OUS { format!(" (Liste auf {MAX_LISTED_OUS} gekürzt)") } else { String::new() }
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-020

pub struct TrustTgtDelegation;

static DOM_020: CheckMeta = CheckMeta {
    id: "DOM-020",
    title: "TGT-Delegation über Vertrauensstellungen aktiviert",
    category: Category::DomainConfiguration,
    rationale: "Ist TGT-Delegation über einen Forest-/externen Trust aktiviert, erhalten Server \
                mit uneingeschränkter Delegation in der vertrauenden Domäne die TGTs von \
                Benutzern der Partnerdomäne. Wer einen solchen Server kontrolliert, kann diese \
                Identitäten – bei erzwungener Anmeldung (Coercion) auch Domain Controller der \
                Partnerseite – übernehmen. Microsoft deaktiviert TGT-Delegation über Trusts \
                standardmäßig (seit KB4490425).",
    recommendation: "TGT-Delegation auf dem Trust wieder deaktivieren (netdom trust <Domäne> \
                     /domain:<Partner> /EnableTgtDelegation:No) und uneingeschränkte Delegation \
                     auf Servern vermeiden. Nur bei zwingendem Bedarf und nach Risikoabwägung \
                     aktiviert lassen.",
    references: &[REF_TRUSTS],
};

impl Check for TrustTgtDelegation {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_020
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::Info;
        let mut affected = Vec::new();
        for t in &ctx.snap.trusts {
            if t.direction == trust_direction::DISABLED
                || t.attributes & ta::WITHIN_FOREST != 0
                || t.trust_type == trust_type::MIT
                || t.attributes & ta::CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION == 0
            {
                continue;
            }
            // Inbound = the partner trusts us: our users and DCs authenticate there and
            // their TGTs can be captured on partner servers with unconstrained delegation.
            let inbound = t.direction & trust_direction::INBOUND != 0;
            let outbound = t.direction & trust_direction::OUTBOUND != 0;
            let sev = if inbound { Severity::High } else { Severity::Medium };
            severity = severity.min(sev);
            let mut detail = match (inbound, outbound) {
                (true, true) => "TGT-Delegation aktiv; TGTs eigener Benutzer/DCs und der Partner-Benutzer können delegiert werden",
                (true, false) => "TGT-Delegation aktiv; TGTs eigener Benutzer und DCs können auf Partner-Server gelangen (eingehend)",
                _ => "TGT-Delegation aktiv; TGTs von Partner-Benutzern können hier hinterlegt werden (ausgehend)",
            }
            .to_owned();
            if t.attributes & ta::CROSS_ORGANIZATION_NO_TGT_DELEGATION != 0 {
                detail.push_str("; widersprüchlich: NO_TGT_DELEGATION ebenfalls gesetzt");
            }
            affected.push(AffectedObject::new(t.partner.clone(), String::new(), detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} Vertrauensstellungen mit aktivierter TGT-Delegation.", affected.len()),
            affected,
        }
    }
}

#[cfg(test)]
mod dom020_tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;

    fn trust(direction: u32, attributes: u32, trust_type: u32) -> Trust {
        Trust {
            partner: "partner.example".into(),
            flat_name: None,
            direction,
            trust_type,
            attributes,
            sid: None,
            when_created: None,
            supported_enc_types: None,
            when_changed: None,
        }
    }

    fn run(trusts: Vec<Trust>) -> Outcome {
        let mut snap = base();
        snap.trusts = trusts;
        let t = Thresholds::default();
        TrustTgtDelegation.run(&Context::new(&snap, &t))
    }

    #[test]
    fn tgt_delegation() {
        let on = ta::FOREST_TRANSITIVE | ta::CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION;
        assert_eq!(run(vec![]), Outcome::Pass);
        assert_eq!(run(vec![trust(trust_direction::BIDIRECTIONAL, ta::FOREST_TRANSITIVE, trust_type::UPLEVEL)]), Outcome::Pass);
        let Outcome::Finding { severity, .. } = run(vec![trust(trust_direction::INBOUND, on, trust_type::UPLEVEL)]) else { panic!() };
        assert_eq!(severity, Severity::High);
        let Outcome::Finding { severity, .. } = run(vec![trust(trust_direction::OUTBOUND, on, trust_type::UPLEVEL)]) else { panic!() };
        assert_eq!(severity, Severity::Medium);
    }

    #[test]
    fn ignores_internal_mit_disabled() {
        let on = ta::CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION;
        assert_eq!(run(vec![trust(trust_direction::BIDIRECTIONAL, on | ta::WITHIN_FOREST, trust_type::UPLEVEL)]), Outcome::Pass);
        assert_eq!(run(vec![trust(trust_direction::BIDIRECTIONAL, on, trust_type::MIT)]), Outcome::Pass);
        assert_eq!(run(vec![trust(trust_direction::DISABLED, on, trust_type::UPLEVEL)]), Outcome::Pass);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::{FineGrainedPolicy, Snapshot};

    fn run(check: &dyn Check, snap: &Snapshot) -> Outcome {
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
    fn default_containers_and_ou_protection() {
        use crate::model::{OrgUnit, OrgUnits};
        let mut snap = base();
        assert!(matches!(run(&DefaultContainers, &snap), Outcome::NotApplicable(_)));
        assert!(matches!(run(&UnprotectedOus, &snap), Outcome::NotApplicable(_)));
        let mut ou = OrgUnits {
            default_computers_dn: Some(format!("OU=Rechner,{DOMAIN_DN}")),
            default_users_dn: Some(format!("cn=users,{}", DOMAIN_DN.to_lowercase())),
            ous: vec![
                OrgUnit { dn: format!("OU=A,{DOMAIN_DN}"), protected: Some(true), security_descriptor: None },
                OrgUnit { dn: format!("OU=B,{DOMAIN_DN}"), protected: Some(false), security_descriptor: None },
                OrgUnit { dn: format!("OU=C,{DOMAIN_DN}"), protected: None, security_descriptor: None },
            ],
        };
        snap.org_units = Some(ou.clone());
        // computers redirected, users still default
        let Outcome::Finding { affected, .. } = run(&DefaultContainers, &snap) else { panic!("Befund erwartet") };
        assert_eq!(affected.len(), 1);
        assert!(affected[0].detail.contains("Benutzer"));
        // unreadable SD (None) is not counted as unprotected
        let Outcome::Finding { affected, .. } = run(&UnprotectedOus, &snap) else { panic!("Befund erwartet") };
        assert_eq!(affected.len(), 1);
        ou.default_users_dn = Some(format!("OU=Nutzer,{DOMAIN_DN}"));
        ou.ous[1].protected = Some(true);
        snap.org_units = Some(ou);
        assert_eq!(run(&DefaultContainers, &snap), Outcome::Pass);
        assert_eq!(run(&UnprotectedOus, &snap), Outcome::Pass);
    }

    fn weak() -> PasswordPolicy {
        PasswordPolicy {
            min_length: Some(7),
            history_length: Some(24),
            complexity: Some(true),
            reversible_encryption: Some(false),
            max_age: Some(AdInterval::Seconds(3_628_800)),
            min_age: Some(AdInterval::Seconds(86_400)),
            lockout_threshold: Some(0),
            lockout_duration: None,
            lockout_window: None,
        }
    }

    #[test]
    fn default_policy() {
        let mut snap = base();
        assert_eq!(run(&DefaultPasswordPolicy, &snap), Outcome::Pass);
        snap.domain.password_policy = weak();
        let Outcome::Finding { severity, summary, .. } = run(&DefaultPasswordPolicy, &snap) else {
            panic!()
        };
        assert_eq!(severity, Severity::High);
        assert!(summary.contains("Mindestlänge 7") && summary.contains("keine Kontosperrung"));
        snap.domain.password_policy.min_length = Some(14);
        snap.domain.password_policy.lockout_threshold = Some(10);
        assert_eq!(run(&DefaultPasswordPolicy, &snap), Outcome::Pass);
    }

    #[test]
    fn fgpp() {
        let mut snap = base();
        let text = |snap: &Snapshot| match run(&FineGrainedPolicies, snap) {
            Outcome::NotApplicable(t) => t,
            other => panic!("nicht zutreffend erwartet: {other:?}"),
        };
        assert!(text(&snap).contains("ohne Leserecht"));
        snap.collected_as = "u:corp\\administrator".into();
        assert!(text(&snap).contains("als Domain Admin geprüft"));
        snap.warnings.push("Fine-Grained Password Policies: Abfrage fehlgeschlagen".into());
        assert!(text(&snap).contains("ohne Leserecht"));
        snap.warnings.clear();
        snap.collected_as = "u:OTHER\\Administrator".into();
        assert!(text(&snap).contains("ohne Leserecht"));
        let mut strong = weak();
        strong.min_length = Some(16);
        strong.lockout_threshold = Some(5);
        snap.fine_grained_policies = vec![
            FineGrainedPolicy {
                name: "Admins".into(),
                dn: "CN=Admins".into(),
                precedence: Some(1),
                policy: strong,
                applies_to: vec!["CN=Domain Admins".into()],
            },
            FineGrainedPolicy {
                name: "Legacy".into(),
                dn: "CN=Legacy".into(),
                precedence: Some(10),
                policy: PasswordPolicy {
                    reversible_encryption: Some(true),
                    ..weak()
                },
                applies_to: vec![],
            },
        ];
        let Outcome::Finding { severity, affected, .. } = run(&FineGrainedPolicies, &snap) else {
            panic!()
        };
        assert_eq!(severity, Severity::High);
        assert_eq!(affected.len(), 1);
        assert!(affected[0].detail.contains("umkehrbare"));
    }

    #[test]
    fn maq_levels_recycle() {
        let mut snap = base();
        assert_eq!(run(&MachineAccountQuota, &snap), Outcome::Pass);
        snap.domain.machine_account_quota = Some(10);
        assert_eq!(sev(run(&MachineAccountQuota, &snap)), Severity::Medium);

        assert_eq!(run(&FunctionalLevels, &snap), Outcome::Pass);
        snap.domain.functional_level = Some(6);
        assert_eq!(sev(run(&FunctionalLevels, &snap)), Severity::Low);
        snap.forest.functional_level = Some(4);
        assert_eq!(sev(run(&FunctionalLevels, &snap)), Severity::Medium);

        assert_eq!(run(&RecycleBin, &snap), Outcome::Pass);
        snap.forest.recycle_bin_enabled = Some(false);
        assert_eq!(sev(run(&RecycleBin, &snap)), Severity::Low);
    }

    #[test]
    fn laps() {
        let mut snap = base();
        assert!(matches!(run(&LapsCoverage, &snap), Outcome::NotApplicable(_)));
        for i in 0..4 {
            let mut c = computer(&format!("PC{i}"), 5000 + i);
            c.operating_system = Some("Windows 11 Pro".into());
            if i < 3 {
                c.windows_laps_expiration = Some(NOW + 86_400);
            }
            snap.accounts.push(c);
        }
        // Not Windows: neither listed nor part of the total.
        for (i, os) in [None, Some("SLES"), Some("unknown")].into_iter().enumerate() {
            let mut c = computer(&format!("NAS{i}"), 6000 + i as u32);
            c.operating_system = os.map(Into::into);
            snap.accounts.push(c);
        }
        let Outcome::Finding { severity, affected, summary } = run(&LapsCoverage, &snap) else {
            panic!()
        };
        assert_eq!(affected.len(), 1);
        assert!(summary.starts_with("1 von 4 ") && summary.contains("eingetragen: 3."));
        assert_eq!(severity, Severity::Medium); // 25 %
        assert_eq!(affected[0].name, "PC3$");
        snap.forest.windows_laps_schema = false;
        assert_eq!(sev(run(&LapsCoverage, &snap)), Severity::High);
    }

    #[test]
    fn trusts() {
        let mut snap = base();
        assert_eq!(run(&Trusts, &snap), Outcome::Pass);
        let ext = Trust {
            partner: "partner.example".into(),
            flat_name: Some("PARTNER".into()),
            direction: trust_direction::BIDIRECTIONAL,
            trust_type: trust_type::UPLEVEL,
            attributes: 0,
            sid: None,
            when_created: None,
            supported_enc_types: None,
            when_changed: None,
        };
        snap.trusts.push(ext.clone());
        let Outcome::Finding { severity, affected, .. } = run(&Trusts, &snap) else { panic!() };
        assert_eq!(severity, Severity::High);
        assert!(affected[0].detail.contains("SID-Filterung"));

        snap.trusts = vec![Trust {
            attributes: ta::QUARANTINED_DOMAIN | ta::CROSS_ORGANIZATION | ta::USES_AES_KEYS,
            ..ext.clone()
        }];
        assert_eq!(sev(run(&Trusts, &snap)), Severity::Info);

        snap.trusts = vec![Trust {
            attributes: ta::WITHIN_FOREST,
            ..ext
        }];
        assert_eq!(sev(run(&Trusts, &snap)), Severity::Info);
    }
}
