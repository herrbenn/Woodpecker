//! Category "Zertifikatsdienste (AD CS)": certificate template and PKI object
//! misconfigurations that are visible via LDAP (ESC1–5, ESC9, ESC13, ESC15).
//! Not covered (need CA registry/RPC/HTTP): ESC6, ESC7, ESC8, ESC10, ESC11.

use std::collections::BTreeSet;

use super::acl::Principals;
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::Bytes;
use crate::model::pki::{CertTemplate, Pki, eku, enrollment_flag};
use crate::model::sd::{Guid, SecurityDescriptor, rights as r};

const REF_CPO: &str = "https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf";
const REF_ESC9: &str = "https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7";
const REF_ESC15: &str = "https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc";
const REF_ESC13: &str = "https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53";

/// Certificate-Enrollment and Certificate-AutoEnrollment extended rights.
const ENROLL: Guid = Guid::from_fields(0x0e10_c968, 0x78fb, 0x11d2, [0x90, 0xd4, 0x00, 0xc0, 0x4f, 0x79, 0xdc, 0x55]);
const AUTO_ENROLL: Guid = Guid::from_fields(0xa05b_8cc2, 0x17bc, 0x4802, [0xa7, 0x10, 0xe7, 0xc1, 0x5a, 0xb8, 0x66, 0xa2]);

/// Non-Tier-0 principals that may enroll / modify an object.
#[derive(Debug, Default)]
struct Access {
    enroll: BTreeSet<String>,
    write: BTreeSet<String>,
}

/// None = SD missing or unparseable. Only allow ACEs count (deny ignored, as in acl.rs).
fn access(p: &Principals, raw: Option<&Bytes>) -> Option<Access> {
    let sd = SecurityDescriptor::parse(&raw?.0).ok()?;
    let mut a = Access::default();
    if sd.has_null_dacl() {
        a.enroll.insert("Everyone (NULL-DACL)".into());
        a.write.insert("Everyone (NULL-DACL)".into());
    }
    if let Some(o) = sd.owner.as_ref().filter(|o| !p.is_tier0(o)) {
        a.write.insert(format!("{} (Besitzer)", p.name(o)));
    }
    for ace in sd.allow_aces() {
        let Some(sid) = ace.sid.as_ref().filter(|s| !p.is_tier0(s)) else { continue };
        let m = ace.mask;
        let full = m & r::GENERIC_ALL != 0 || m & r::FULL_CONTROL == r::FULL_CONTROL;
        let ext = m & r::CONTROL_ACCESS != 0;
        if full || (ext && matches!(ace.object_type, None | Some(ENROLL) | Some(AUTO_ENROLL))) {
            a.enroll.insert(p.name(sid));
        }
        // Any WriteProperty counts, also object-scoped: one attribute (name flag,
        // EKUs, cACertificate …) is enough for ESC4/ESC5. Default templates carry WriteProperty
        // scoped to the enroll right, which names no attribute and so grants no write.
        let write_prop = m & r::WRITE_PROP != 0 && !matches!(ace.object_type, Some(ENROLL) | Some(AUTO_ENROLL));
        if full || write_prop || m & (r::WRITE_DAC | r::WRITE_OWNER | r::GENERIC_WRITE) != 0 {
            a.write.insert(p.name(sid));
        }
    }
    Some(a)
}

fn join(s: &BTreeSet<String>) -> String {
    s.iter().map(String::as_str).collect::<Vec<_>>().join(", ")
}

/// Pki data or the reason why the checks cannot run.
fn pki<'a>(ctx: &Context<'a>) -> Result<&'a Pki, Outcome> {
    match &ctx.snap.pki {
        None => Err(Outcome::NotApplicable(
            "AD CS nicht erfasst (älterer Snapshot oder fehlende Leserechte, siehe Hinweise).".into(),
        )),
        Some(p) if p.authorities.is_empty() => Err(Outcome::NotApplicable(
            "Keine Enterprise-Zertifizierungsstelle gefunden.".into(),
        )),
        Some(p) => Ok(p),
    }
}

/// Templates published by at least one CA, with the CA names.
/// shortcut: unpublished templates are skipped (can't be requested until a CA
/// admin publishes them); list them too if that ever matters.
fn published(pki: &Pki) -> Vec<(&CertTemplate, Vec<&str>)> {
    pki.templates
        .iter()
        .filter_map(|t| {
            let cas: Vec<&str> = pki
                .authorities
                .iter()
                .filter(|c| c.templates.iter().any(|n| n.eq_ignore_ascii_case(&t.name)))
                .map(|c| c.name.as_str())
                .collect();
            (!cas.is_empty()).then_some((t, cas))
        })
        .collect()
}

/// Common run for template checks: `pred` selects vulnerable templates,
/// `write` = look at modify rights (ESC4) instead of enrollment rights.
fn template_check(ctx: &Context<'_>, pred: fn(&CertTemplate) -> bool, write: bool, severity: Severity) -> Outcome {
    let pki = match pki(ctx) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let p = Principals::new(ctx);
    let mut affected = Vec::new();
    let mut unread = Vec::new();
    for (t, cas) in published(pki) {
        if !pred(t) {
            continue;
        }
        let Some(a) = access(&p, t.security_descriptor.as_ref()) else {
            unread.push(t.name.as_str());
            continue;
        };
        let who = if write { &a.write } else { &a.enroll };
        if who.is_empty() {
            continue;
        }
        let label = if write { "Ändern" } else { "Registrieren" };
        affected.push(AffectedObject::new(
            t.display_name.clone().unwrap_or_else(|| t.name.clone()),
            t.dn.clone(),
            format!("{label}: {}; CA: {}", join(who), cas.join(", ")),
        ));
    }
    if affected.is_empty() {
        return if unread.is_empty() {
            Outcome::Pass
        } else {
            Outcome::NotApplicable(format!("Berechtigungen nicht lesbar: {}", unread.join(", ")))
        };
    }
    Outcome::Finding {
        severity,
        summary: format!(
            "{} veröffentlichte Zertifikatvorlagen sind für nicht privilegierte Principals ausnutzbar.",
            affected.len()
        ),
        affected,
    }
}

fn esc1(t: &CertTemplate) -> bool {
    t.enrollee_supplies_subject() && t.client_auth() && t.issued_unattended()
}

// ---------------------------------------------------------------- PKI-001 / ESC1

pub struct Esc1;

static PKI_001: CheckMeta = CheckMeta {
    id: "PKI-001",
    title: "ESC1: Vorlage mit frei wählbarem Antragsteller und Client-Authentifizierung",
    category: Category::Pki,
    rationale: "Der Antragsteller darf Subject/SAN selbst angeben, das Zertifikat taugt zur \
                Anmeldung und wird ohne Genehmigung ausgestellt. Jeder Berechtigte kann damit ein \
                Zertifikat auf den Namen eines Domain Admins anfordern und sich als dieser \
                anmelden – direkter Weg zur Übernahme der Domäne.",
    recommendation: "In der Vorlage „Antragsteller gibt Namen an“ abschalten (Namen aus AD \
                     erstellen) oder Genehmigung durch CA-Manager erzwingen. Registrierungsrechte \
                     auf die Gruppe beschränken, die die Vorlage wirklich braucht. Nicht benötigte \
                     Vorlagen auf der CA nicht veröffentlichen.",
    references: &[REF_CPO],
};

impl Check for Esc1 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_001
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        template_check(ctx, esc1, false, Severity::Critical)
    }
}

// ---------------------------------------------------------------- PKI-002 / ESC2

pub struct Esc2;

static PKI_002: CheckMeta = CheckMeta {
    id: "PKI-002",
    title: "ESC2: Vorlage für beliebige Zwecke (Any Purpose / ohne EKU)",
    category: Category::Pki,
    rationale: "Zertifikate ohne Verwendungszweck oder mit „Any Purpose“ gelten für alles, auch \
                für Client-Authentifizierung und als Registrierungs-Agent (Grundlage für ESC3). \
                Ohne Genehmigung kann jeder Berechtigte solche Zertifikate beziehen.",
    recommendation: "Verwendungszwecke (EKU) auf das Nötige beschränken, Registrierungsrechte \
                     einschränken oder Genehmigung durch CA-Manager erzwingen.",
    references: &[REF_CPO],
};

impl Check for Esc2 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_002
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // Any Purpose + supplied subject is already ESC1.
        template_check(ctx, |t| t.any_purpose() && t.issued_unattended() && !t.enrollee_supplies_subject(), false, Severity::High)
    }
}

// ---------------------------------------------------------------- PKI-003 / ESC3

pub struct Esc3;

static PKI_003: CheckMeta = CheckMeta {
    id: "PKI-003",
    title: "ESC3: Registrierungs-Agent-Vorlage für nicht privilegierte Benutzer",
    category: Category::Pki,
    rationale: "Ein Zertifikat mit EKU „Zertifikatanforderungs-Agent“ erlaubt, Zertifikate im \
                Namen anderer Benutzer zu beantragen – auch für Domain Admins, sofern die CA keine \
                Agent-Einschränkungen hat.",
    recommendation: "Registrierungsrechte für Agent-Vorlagen auf wenige, geschützte Konten \
                     beschränken und auf der CA „Registrierungs-Agents einschränken“ konfigurieren.",
    references: &[REF_CPO],
};

impl Check for Esc3 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_003
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        template_check(
            ctx,
            |t| t.issued_unattended() && t.effective_ekus().iter().any(|e| e == eku::CERT_REQUEST_AGENT),
            false,
            Severity::High,
        )
    }
}

// ---------------------------------------------------------------- PKI-004 / ESC4

pub struct Esc4;

static PKI_004: CheckMeta = CheckMeta {
    id: "PKI-004",
    title: "ESC4: Nicht privilegierte Principals dürfen Zertifikatvorlagen ändern",
    category: Category::Pki,
    rationale: "Wer eine veröffentlichte Vorlage ändern darf (Vollzugriff, Schreiben, WriteDacl, \
                WriteOwner oder Besitzer), kann sie in eine ESC1-Vorlage umbauen und sich damit \
                als beliebiger Benutzer anmelden.",
    recommendation: "Schreib- und Besitzrechte an Vorlagen nur Enterprise Admins / Domain Admins \
                     der Root-Domäne lassen; andere Einträge entfernen.",
    references: &[REF_CPO],
};

impl Check for Esc4 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_004
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        template_check(ctx, |_| true, true, Severity::Critical)
    }
}

// ---------------------------------------------------------------- PKI-005 / ESC5

pub struct Esc5;

static PKI_005: CheckMeta = CheckMeta {
    id: "PKI-005",
    title: "ESC5: Gefährliche Rechte auf PKI-Objekten (CA, NTAuthCertificates, Vorlagen-Container)",
    category: Category::Pki,
    rationale: "Wer das CA-Objekt, NTAuthCertificates oder den Vorlagen-Container ändern darf, kann \
                eigene CAs für die Domänenanmeldung vertrauenswürdig machen oder neue, \
                verwundbare Vorlagen anlegen.",
    recommendation: "Schreibrechte auf diesen Objekten nur Enterprise Admins lassen.",
    references: &[REF_CPO],
};

impl Check for Esc5 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_005
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let pki = match pki(ctx) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let p = Principals::new(ctx);
        let cfg = &ctx.snap.forest.configuration_dn;
        let pks = format!("CN=Public Key Services,CN=Services,{cfg}");
        let mut objects: Vec<(String, String, Option<&Bytes>)> = pki
            .authorities
            .iter()
            .map(|c| (format!("CA {}", c.name), c.dn.clone(), c.security_descriptor.as_ref()))
            .collect();
        objects.push(("NTAuthCertificates".into(), format!("CN=NTAuthCertificates,{pks}"), pki.ntauth_sd.as_ref()));
        objects.push((
            "Certificate Templates".into(),
            format!("CN=Certificate Templates,{pks}"),
            pki.templates_container_sd.as_ref(),
        ));
        let mut affected = Vec::new();
        let mut unread = Vec::new();
        for (name, dn, sd) in objects {
            match access(&p, sd) {
                None => unread.push(name),
                Some(a) if !a.write.is_empty() => {
                    affected.push(AffectedObject::new(name, dn, format!("Ändern: {}", join(&a.write))));
                }
                Some(_) => {}
            }
        }
        let unread_note = (!unread.is_empty()).then(|| format!("Berechtigungen nicht lesbar: {}", unread.join(", ")));
        if affected.is_empty() {
            return unread_note.map_or(Outcome::Pass, Outcome::NotApplicable);
        }
        let mut summary = format!("{} PKI-Objekte sind durch nicht privilegierte Principals änderbar.", affected.len());
        if let Some(n) = unread_note {
            summary = format!("{summary} {n}.");
        }
        Outcome::Finding { severity: Severity::High, summary, affected }
    }
}

// ---------------------------------------------------------------- PKI-006 / ESC9

pub struct Esc9;

static PKI_006: CheckMeta = CheckMeta {
    id: "PKI-006",
    title: "ESC9: Anmelde-Vorlage ohne Sicherheitserweiterung (CT_FLAG_NO_SECURITY_EXTENSION)",
    category: Category::Pki,
    rationale: "Ohne die SID-Sicherheitserweiterung ordnet der DC das Zertifikat nur über UPN/DNS \
                zu. Wer den UPN eines anderen Kontos ändern darf (z. B. GenericWrite auf einen \
                Benutzer), kann sich so als dieses Konto anmelden. Seit dem Durchsetzungsmodus \
                der starken Zertifikatzuordnung (KB5014754) entschärft.",
    recommendation: "Flag „Keine Sicherheitserweiterung“ in der Vorlage entfernen und die starke \
                     Zertifikatzuordnung auf den DCs im Durchsetzungsmodus betreiben.",
    references: &[REF_ESC9],
};

impl Check for Esc9 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_006
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        template_check(
            ctx,
            |t| {
                t.enrollment_flag & enrollment_flag::NO_SECURITY_EXTENSION != 0
                    && t.client_auth()
                    && t.issued_unattended()
            },
            false,
            Severity::Medium,
        )
    }
}

// ---------------------------------------------------------------- PKI-007 / ESC15

pub struct Esc15;

static PKI_007: CheckMeta = CheckMeta {
    id: "PKI-007",
    title: "ESC15 (EKUwu): Schema-v1-Vorlage mit frei wählbarem Antragsteller",
    category: Category::Pki,
    rationale: "Bei Vorlagen der Schemaversion 1 kann der Antragsteller eigene Anwendungsrichtlinien \
                in den Antrag schreiben, die ungepatchte CAs übernehmen (CVE-2024-49019). Mit frei \
                wählbarem Antragsteller wird daraus ein Anmeldezertifikat für beliebige Konten, \
                auch wenn die Vorlage selbst keine Client-Authentifizierung vorsieht (z. B. \
                „Webserver“).",
    recommendation: "CAs mit dem Update vom November 2024 patchen. Registrierungsrechte für \
                     v1-Vorlagen wie „Webserver“ auf die nötigen Gruppen beschränken oder die \
                     Vorlage durch eine duplizierte v2+-Vorlage ersetzen.",
    references: &[REF_ESC15],
};

impl Check for Esc15 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_007
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        // With client auth it is already ESC1.
        template_check(
            ctx,
            |t| t.schema_version == Some(1) && t.enrollee_supplies_subject() && t.issued_unattended() && !t.client_auth(),
            false,
            Severity::High,
        )
    }
}

// ---------------------------------------------------------------- PKI-008 / ESC13

pub struct Esc13;

static PKI_008: CheckMeta = CheckMeta {
    id: "PKI-008",
    title: "ESC13: Ausstellungsrichtlinie einer Vorlage ist mit einer AD-Gruppe verknüpft",
    category: Category::Pki,
    rationale: "Ist eine Ausstellungsrichtlinie (Issuance Policy) per msDS-OIDToGroupLink an eine \
                Gruppe gebunden, erhält jeder, der sich mit einem Zertifikat dieser Vorlage \
                anmeldet, die Rechte dieser Gruppe – ohne Mitglied zu sein. Darf ein nicht \
                privilegierter Principal die Vorlage registrieren, ist das eine Rechteausweitung.",
    recommendation: "Registrierungsrechte der Vorlage auf die Konten beschränken, die die \
                     Gruppenrechte tatsächlich haben sollen, oder die Verknüpfung \
                     msDS-OIDToGroupLink entfernen.",
    references: &[REF_ESC13],
};

impl Check for Esc13 {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_008
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let pki = match pki(ctx) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let Some(links) = &pki.oid_group_links else {
            return Outcome::NotApplicable("Ausstellungsrichtlinien (CN=OID) nicht erfasst.".into());
        };
        let p = Principals::new(ctx);
        let mut affected = Vec::new();
        let mut unread = Vec::new();
        let mut tier0_group = false;
        for (t, cas) in published(pki) {
            if !(t.client_auth() && t.issued_unattended()) {
                continue;
            }
            let groups: Vec<&str> = links
                .iter()
                .filter(|l| t.issuance_policies.contains(&l.oid))
                .map(|l| l.group_dn.as_str())
                .collect();
            if groups.is_empty() {
                continue;
            }
            let Some(a) = access(&p, t.security_descriptor.as_ref()) else {
                unread.push(t.name.as_str());
                continue;
            };
            if a.enroll.is_empty() {
                continue;
            }
            tier0_group |= groups.iter().any(|dn| {
                ctx.snap.groups.iter().any(|g| g.dn.eq_ignore_ascii_case(dn) && p.is_tier0(&g.sid))
            });
            affected.push(AffectedObject::new(
                t.display_name.clone().unwrap_or_else(|| t.name.clone()),
                t.dn.clone(),
                format!("Gruppe: {}; Registrieren: {}; CA: {}", groups.join(", "), join(&a.enroll), cas.join(", ")),
            ));
        }
        if affected.is_empty() {
            return if unread.is_empty() {
                Outcome::Pass
            } else {
                Outcome::NotApplicable(format!("Berechtigungen nicht lesbar: {}", unread.join(", ")))
            };
        }
        Outcome::Finding {
            severity: if tier0_group { Severity::Critical } else { Severity::High },
            summary: format!(
                "{} Vorlagen verleihen über eine verknüpfte Ausstellungsrichtlinie Gruppenrechte.",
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
    use crate::model::Snapshot;
    use crate::model::pki::{CertAuthority, OidGroupLink, name_flag};
    use crate::model::sd::build;
    use crate::model::sid::well_known as wk;

    fn run(check: &dyn Check, snap: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        check.run(&Context::new(snap, &t))
    }

    fn template(name: &str, ekus: &[&str], name_flag: u32, sd: Vec<u8>) -> CertTemplate {
        CertTemplate {
            name: name.into(),
            dn: format!("CN={name},CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example"),
            display_name: None,
            schema_version: Some(2),
            name_flag,
            enrollment_flag: 0,
            ra_signatures: 0,
            ekus: ekus.iter().map(|s| (*s).to_owned()).collect(),
            application_policies: vec![],
            issuance_policies: vec![],
            security_descriptor: Some(Bytes(sd)),
        }
    }

    fn snap_with(templates: Vec<CertTemplate>) -> Snapshot {
        let mut snap = base();
        snap.pki = Some(Pki {
            authorities: vec![CertAuthority {
                enrollment_urls: None,
                name: "CORP-CA".into(),
                dn: "CN=CORP-CA,CN=Enrollment Services".into(),
                dns_host_name: None,
                templates: templates.iter().map(|t| t.name.clone()).collect(),
                security_descriptor: None,
            }],
            templates,
            ntauth_sd: None,
            templates_container_sd: None,
            oid_group_links: Some(vec![]),
            ca_certs: None,
            ca_certs_unreadable: 0,
        });
        snap
    }

    fn da() -> crate::model::Sid {
        dom_sid().with_rid(wk::RID_DOMAIN_ADMINS)
    }

    fn domain_users_enroll() -> Vec<u8> {
        build::sd(&da(), &[build::allow_object(&dom_sid().with_rid(wk::RID_DOMAIN_USERS), r::CONTROL_ACCESS, ENROLL)])
    }

    #[test]
    fn not_applicable_without_pki() {
        let snap = base();
        assert!(matches!(run(&Esc1, &snap), Outcome::NotApplicable(_)));
    }

    #[test]
    fn esc1_found_and_mitigated_by_approval() {
        let t = template("VulnUser", &[eku::CLIENT_AUTH], name_flag::ENROLLEE_SUPPLIES_SUBJECT, domain_users_enroll());
        let mut snap = snap_with(vec![t]);
        let Outcome::Finding { severity, affected, .. } = run(&Esc1, &snap) else {
            panic!("ESC1 erwartet")
        };
        assert_eq!(severity, Severity::Critical);
        assert!(affected[0].detail.contains("Domain Users"));

        let tpl = &mut snap.pki.as_mut().unwrap().templates[0];
        tpl.enrollment_flag |= enrollment_flag::PEND_ALL_REQUESTS;
        assert_eq!(run(&Esc1, &snap), Outcome::Pass);
    }

    #[test]
    fn esc1_ignores_admin_only_and_unpublished() {
        let admin_only = build::sd(&da(), &[build::allow_object(&da(), r::CONTROL_ACCESS, ENROLL)]);
        let t = template("AdminOnly", &[eku::CLIENT_AUTH], name_flag::ENROLLEE_SUPPLIES_SUBJECT, admin_only);
        assert_eq!(run(&Esc1, &snap_with(vec![t])), Outcome::Pass);

        let t = template("Unpublished", &[eku::CLIENT_AUTH], name_flag::ENROLLEE_SUPPLIES_SUBJECT, domain_users_enroll());
        let mut snap = snap_with(vec![t]);
        snap.pki.as_mut().unwrap().authorities[0].templates.clear();
        assert_eq!(run(&Esc1, &snap), Outcome::Pass);
    }

    #[test]
    fn esc2_esc3_esc15() {
        let any = template("AnyPurpose", &[], 0, domain_users_enroll());
        let agent = template("Agent", &[eku::CERT_REQUEST_AGENT], 0, domain_users_enroll());
        let mut web = template("WebServer", &["1.3.6.1.5.5.7.3.1"], name_flag::ENROLLEE_SUPPLIES_SUBJECT, domain_users_enroll());
        web.schema_version = Some(1);
        let snap = snap_with(vec![any, agent, web]);
        assert!(matches!(run(&Esc2, &snap), Outcome::Finding { severity: Severity::High, .. }));
        assert!(matches!(run(&Esc3, &snap), Outcome::Finding { severity: Severity::High, .. }));
        assert!(matches!(run(&Esc15, &snap), Outcome::Finding { severity: Severity::High, .. }));
        // WebServer is server-auth only: not ESC1.
        assert_eq!(run(&Esc1, &snap), Outcome::Pass);
    }

    #[test]
    fn esc4_write_and_owner() {
        let user_sid = dom_sid().with_rid(3000);
        let mut snap = base();
        snap.accounts.push(user("helpdesk", 3000));
        let sd = build::sd(&da(), &[build::allow(&user_sid, r::WRITE_DAC)]);
        let t = template("Editable", &[eku::CLIENT_AUTH], 0, sd);
        let pki = snap_with(vec![t]).pki;
        snap.pki = pki;
        let Outcome::Finding { severity, affected, .. } = run(&Esc4, &snap) else {
            panic!("ESC4 erwartet")
        };
        assert_eq!(severity, Severity::Critical);
        assert!(affected[0].detail.contains("helpdesk"));

        // Non-Tier-0 owner counts as write access.
        let sd = build::sd(&user_sid, &[]);
        let t = template("Owned", &[eku::CLIENT_AUTH], 0, sd);
        snap.pki = snap_with(vec![t]).pki;
        assert!(matches!(run(&Esc4, &snap), Outcome::Finding { .. }));
    }

    #[test]
    fn esc9_flag() {
        let mut t = template("NoExt", &[eku::CLIENT_AUTH], 0, domain_users_enroll());
        t.enrollment_flag |= enrollment_flag::NO_SECURITY_EXTENSION;
        assert!(matches!(run(&Esc9, &snap_with(vec![t])), Outcome::Finding { severity: Severity::Medium, .. }));
    }

    #[test]
    fn esc5_ntauth_writable() {
        let mut snap = snap_with(vec![]);
        let sd = build::sd(&da(), &[build::allow(&wk::authenticated_users(), r::GENERIC_WRITE)]);
        snap.pki.as_mut().unwrap().ntauth_sd = Some(Bytes(sd));
        let Outcome::Finding { affected, .. } = run(&Esc5, &snap) else {
            panic!("ESC5 erwartet")
        };
        assert_eq!(affected[0].name, "NTAuthCertificates");
    }

    #[test]
    fn esc4_object_scoped_write_property() {
        // WriteProperty on msPKI-Certificate-Name-Flag only (schemaIDGUID).
        let name_flag_attr = Guid::from_fields(0xea1d_ddc4, 0x60ff, 0x416e, [0x8c, 0xc0, 0x17, 0xce, 0xe5, 0x34, 0xbc, 0xe7]);
        let sd = build::sd(&da(), &[build::allow_object(&wk::authenticated_users(), r::WRITE_PROP, name_flag_attr)]);
        let t = template("AttrWrite", &[eku::CLIENT_AUTH], 0, sd);
        assert!(matches!(run(&Esc4, &snap_with(vec![t])), Outcome::Finding { .. }));
        // Enroll ACE of the default templates (RP|WP|CR on the enroll right): no write access.
        let mask = r::READ_PROP | r::WRITE_PROP | r::CONTROL_ACCESS;
        let sd = build::sd(&da(), &[build::allow_object(&wk::authenticated_users(), mask, ENROLL)]);
        let t = template("DefaultUser", &[eku::CLIENT_AUTH], 0, sd);
        assert_eq!(run(&Esc4, &snap_with(vec![t])), Outcome::Pass);
    }

    #[test]
    fn esc13_linked_policy() {
        let mut t = template("Linked", &[eku::CLIENT_AUTH], 0, domain_users_enroll());
        t.issuance_policies = vec!["1.2.3.4".into()];
        let mut snap = snap_with(vec![t]);
        assert_eq!(run(&Esc13, &snap), Outcome::Pass);

        let da_dn = snap.groups.iter().find(|g| g.sid == da()).unwrap().dn.clone();
        snap.pki.as_mut().unwrap().oid_group_links =
            Some(vec![OidGroupLink { oid: "1.2.3.4".into(), display_name: None, group_dn: da_dn }]);
        let Outcome::Finding { severity, affected, .. } = run(&Esc13, &snap) else {
            panic!("ESC13 erwartet")
        };
        assert_eq!(severity, Severity::Critical);
        assert!(affected[0].detail.contains("Domain Users"));

        snap.pki.as_mut().unwrap().oid_group_links = None;
        assert!(matches!(run(&Esc13, &snap), Outcome::NotApplicable(_)));
    }

    #[test]
    fn esc5_unreadable_is_not_pass() {
        // snap_with leaves all three ESC5 SDs as None.
        assert!(matches!(run(&Esc5, &snap_with(vec![])), Outcome::NotApplicable(_)));
    }
}
