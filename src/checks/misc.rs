//! Misc. checks on small collector extensions: DOM-027 (smartcard password
//! rotation), DOM-028 (NTFRS), DOM-029 (Java schema), DOM-030 (unresolved
//! SIDs in ACEs), PRIV-013 (DisplaySpecifier admin context menu).

use std::collections::BTreeMap;

use super::acl::Principals;
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::flags::uac;
use crate::model::sd::SecurityDescriptor;
use crate::model::{Bytes, Sid};

const REF_SMARTCARD: &str = "https://learn.microsoft.com/de-de/windows-server/security/credentials-protection-and-management/whats-new-in-credential-protection";
const REF_FRS: &str = "https://learn.microsoft.com/de-de/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr";
const REF_JAVA: &str = "https://www.rfc-editor.org/rfc/rfc2713";
const REF_ADMIN_MENU: &str = "https://learn.microsoft.com/de-de/windows/win32/ad/extending-the-user-interface-for-directory-objects";

/// Domain functional level Windows Server 2016.
const DFL_2016: u32 = 7;

// ---------------------------------------------------------------- DOM-027

pub struct SmartcardPwdRotation;

static DOM_027: CheckMeta = CheckMeta {
    id: "DOM-027",
    title: "Automatische Kennwortrotation für Smartcard-Konten nicht aktiviert",
    category: Category::DomainConfiguration,
    rationale: "Konten mit „Smartcard erforderlich“ behalten ihren Kennwort-Hash dauerhaft, auch \
                wenn niemand ihn kennt. Ein einmal abgeflossener Hash bleibt so unbegrenzt \
                nutzbar (Pass-the-Hash). Ab Domänenfunktionsebene 2016 kann AD den Hash \
                abhängig von der Kennwortrichtlinie automatisch erneuern.",
    recommendation: "Das Domänenattribut msDS-ExpirePasswordsOnSmartCardOnlyAccounts auf TRUE \
                     setzen (Active Directory-Verwaltungscenter bzw. Set-ADDomain \
                     -SmartcardLogonRequiredPasswordRotation, je nach Version) und die Auswirkung auf \
                     Dienste mit Smartcard-Konten vorab prüfen.",
    references: &[REF_SMARTCARD],
};

impl Check for SmartcardPwdRotation {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_027
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(on) = ctx.snap.misc.smartcard_pwd_rotation else {
            return Outcome::NotApplicable("Attribut nicht erfasst (älterer Snapshot oder nicht lesbar).".into());
        };
        if !ctx.snap.domain.functional_level.is_some_and(|l| l >= DFL_2016) {
            return Outcome::NotApplicable("Domänenfunktionsebene unter Windows Server 2016.".into());
        }
        let n = ctx
            .accounts()
            .filter(|(_, a)| a.is_enabled() && a.uac & uac::SMARTCARD_REQUIRED != 0)
            .count();
        if n == 0 {
            return Outcome::NotApplicable("Keine aktivierten Konten mit „Smartcard erforderlich“.".into());
        }
        if on {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!(
                "Kennwortrotation für Smartcard-Konten ist deaktiviert; {n} aktivierte Konten betroffen \
                 (siehe auch HYG-011 für bereits veraltete Hashes)."
            ),
            affected: vec![AffectedObject::new(
                ctx.snap.domain.dns_name.clone(),
                ctx.snap.domain.dn.clone(),
                "msDS-ExpirePasswordsOnSmartCardOnlyAccounts = FALSE/nicht gesetzt",
            )],
        }
    }
}

// ---------------------------------------------------------------- DOM-037

pub struct UnauthenticatedBind;

static DOM_037: CheckMeta = CheckMeta {
    id: "DOM-037",
    title: "LDAP-Anmeldung ohne Kennwort wird nicht abgelehnt (DenyUnauthenticatedBind)",
    category: Category::DomainConfiguration,
    rationale: "Ein Simple Bind mit Benutzername und leerem Kennwort gilt in LDAP als anonyme \
                Anmeldung und meldet Erfolg. Anwendungen, die nur den Erfolg des Binds prüfen, \
                lassen damit jeden ohne Kennwort hinein. Domain Controller ab Windows Server 2019 \
                können solche Anmeldungen ablehnen.",
    recommendation: "Bei msDS-Other-Settings am Objekt CN=Directory Service,CN=Windows NT,\
                     CN=Services in der Konfigurationspartition den Wert DenyUnauthenticatedBind=1 \
                     ergänzen (vorhandene Werte behalten). Vorher Anwendungen mit LDAP-Anbindung testen.",
    references: &["https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/3f0137a1-63df-400c-bf97-e1040f055a99"],
};

impl Check for UnauthenticatedBind {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_037
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        match ctx.snap.misc.deny_unauthenticated_bind {
            None => Outcome::NotApplicable("Attribut nicht erfasst (älterer Snapshot oder nicht lesbar).".into()),
            Some(true) => Outcome::Pass,
            Some(false) => Outcome::Finding {
                severity: Severity::Info,
                summary: "Domain Controller lehnen LDAP-Anmeldungen mit leerem Kennwort nicht ab.".into(),
                affected: vec![AffectedObject::new(
                    "msDS-Other-Settings",
                    format!("CN=Directory Service,CN=Windows NT,CN=Services,{}", ctx.snap.forest.configuration_dn),
                    "DenyUnauthenticatedBind=1 fehlt",
                )],
            },
        }
    }
}

// ---------------------------------------------------------------- DOM-028

pub struct NtfrsSysvol;

static DOM_028: CheckMeta = CheckMeta {
    id: "DOM-028",
    title: "SYSVOL wird noch mit NTFRS repliziert",
    category: Category::DomainConfiguration,
    rationale: "Der File Replication Service (FRS) ist veraltet und seit Windows Server 2016 für \
                SYSVOL nicht mehr unterstützt. Er ist störanfällig (Journal-Wrap), kennt keine \
                moderne SMB-Härtung (SMB1 wird benötigt) und verhindert den Einsatz neuer DCs.",
    recommendation: "SYSVOL mit dfsrmig auf DFSR migrieren (Zustände Prepared, Redirected, \
                     Eliminated) und danach FRS-Dienst auf den DCs deaktivieren; SMB1 abschalten.",
    references: &[REF_FRS],
};

impl Check for NtfrsSysvol {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_028
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(frs) = ctx.snap.misc.sysvol_uses_frs else {
            return Outcome::NotApplicable("FRS-Container nicht erfasst (älterer Snapshot oder nicht lesbar).".into());
        };
        let dcs = ctx.accounts().filter(|(_, a)| a.is_domain_controller()).count();
        if dcs < 2 {
            return Outcome::NotApplicable("Weniger als zwei Domain Controller, keine SYSVOL-Replikation.".into());
        }
        if !frs {
            return Outcome::Pass;
        }
        // Global dfsrmig state; without it (never started, old snapshot) the FRS object decides.
        let (severity, summary) = match ctx.snap.misc.dfsr_migration_flags {
            Some(32) => (
                Severity::Low,
                "SYSVOL läuft bereits über DFSR, die Migration ist aber nicht abgeschlossen (Zustand Redirected).".into(),
            ),
            Some(48) => (
                Severity::Info,
                "SYSVOL ist laut msDFSR-Flags auf DFSR migriert (Eliminated), das alte FRS-Objekt ist aber noch vorhanden. \
                 Mit „dfsrmig /getmigrationstate“ prüfen, ob alle Domain Controller fertig sind."
                    .into(),
            ),
            Some(16) => (
                Severity::Medium,
                format!("SYSVOL wird bei {dcs} Domain Controllern noch mit NTFRS repliziert (Migration im Zustand Prepared)."),
            ),
            _ => (
                Severity::Medium,
                format!("SYSVOL wird bei {dcs} Domain Controllern noch mit NTFRS repliziert."),
            ),
        };
        Outcome::Finding {
            severity,
            summary,
            affected: vec![AffectedObject::new(
                ctx.snap.domain.dns_name.clone(),
                format!("CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,{}", ctx.snap.domain.dn),
                "FRS-Objekt für SYSVOL vorhanden",
            )],
        }
    }
}

// ---------------------------------------------------------------- DOM-029

pub struct JavaSchema;

static DOM_029: CheckMeta = CheckMeta {
    id: "DOM-029",
    title: "Java-Schemaerweiterung (RFC 2713)",
    category: Category::DomainConfiguration,
    rationale: "Das Schema enthält Java-Objekte (javaClassName, javaSerializedData, …). Solche \
                Attribute speichern serialisierte Java-Objekte oder Codebase-URLs im Verzeichnis; \
                Anwendungen, die sie per JNDI laden, sind für Deserialisierungs- und \
                Remote-Code-Angriffe (z. B. Log4Shell-Muster) anfällig.",
    recommendation: "Prüfen, ob Anwendungen die Java-Objekte nutzen. Wenn nicht, die Erweiterung \
                     nicht verwenden; Schemaobjekte lassen sich nur deaktivieren, nicht löschen. \
                     Schreibrechte auf diese Attribute nicht delegieren.",
    references: &[REF_JAVA],
};

impl Check for JavaSchema {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_029
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(names) = &ctx.snap.misc.java_schema else {
            return Outcome::NotApplicable("Schema nicht erfasst (älterer Snapshot oder nicht lesbar).".into());
        };
        if names.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!("Schema enthält {} Java-Objekte nach RFC 2713.", names.len()),
            affected: names
                .iter()
                .map(|n| AffectedObject::new(n.clone(), format!("CN={n},{}", ctx.snap.forest.schema_dn), "Schemaobjekt"))
                .collect(),
        }
    }
}

// ---------------------------------------------------------------- DOM-030

pub struct UnresolvedSidAces;

static DOM_030: CheckMeta = CheckMeta {
    id: "DOM-030",
    title: "Berechtigungen für nicht auflösbare SIDs",
    category: Category::DomainConfiguration,
    rationale: "ACEs auf Domänenobjekt, AdminSDHolder oder GPOs, deren SID zu keinem Konto und \
                keiner Gruppe mehr gehört, stammen von gelöschten Principals. Wird die SID \
                (z. B. durch Wiederverwendung einer RID oder SID-History) später wieder vergeben, \
                erbt der neue Träger die Rechte.",
    recommendation: "Verwaiste ACEs entfernen. Vor dem Löschen prüfen, ob das Konto nur in einer \
                     vertrauten Domäne existiert.",
    references: &[REF_ADMIN_MENU_ACL],
};

const REF_ADMIN_MENU_ACL: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory";

/// SIDs of this domain with RID >= 1000 that match no account or group.
fn unresolved(p: &Principals, domain: &Sid, raw: &Bytes) -> Option<Vec<Sid>> {
    let sd = SecurityDescriptor::parse(&raw.0).ok()?;
    let mut out: Vec<Sid> = sd
        .allow_aces()
        .filter_map(|a| a.sid.clone())
        // Principals::name falls back to the SID string for unknown SIDs.
        .filter(|s| s.is_in_domain(domain) && s.rid().is_some_and(|r| r >= 1000) && p.name(s) == s.to_string())
        .collect();
    out.sort();
    out.dedup();
    Some(out)
}

impl Check for UnresolvedSidAces {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_030
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let snap = ctx.snap;
        let mut targets: Vec<(String, &Bytes)> = Vec::new();
        targets.extend(snap.domain.security_descriptor.as_ref().map(|b| ("Domänenobjekt".to_owned(), b)));
        targets.extend(snap.domain.admin_sd_holder_sd.as_ref().map(|b| ("AdminSDHolder".to_owned(), b)));
        if let Some(gp) = &snap.group_policy {
            for g in &gp.gpos {
                if let Some(b) = &g.security_descriptor {
                    targets.push((format!("GPO {}", g.name.as_deref().unwrap_or(&g.guid)), b));
                }
            }
        }
        for ou in snap.org_units.iter().flat_map(|o| &o.ous) {
            if let Some(b) = &ou.security_descriptor {
                targets.push((ou.dn.clone(), b));
            }
        }
        if targets.is_empty() {
            return Outcome::NotApplicable("Security Descriptors nicht erfasst.".into());
        }
        let p = Principals::new(ctx);
        let mut by_sid: BTreeMap<Sid, Vec<String>> = BTreeMap::new();
        for (name, raw) in &targets {
            for s in unresolved(&p, &snap.domain.sid, raw).unwrap_or_default() {
                by_sid.entry(s).or_default().push(name.clone());
            }
        }
        if by_sid.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Low,
            summary: format!(
                "{} SIDs ohne zugehöriges Konto oder Gruppe haben Berechtigungen auf {} geprüften Objekten \
                 (Domäne, AdminSDHolder, GPOs, OUs).",
                by_sid.len(),
                targets.len()
            ),
            affected: by_sid
                .into_iter()
                .map(|(s, on)| AffectedObject::new(s.to_string(), String::new(), format!("SID nicht auflösbar; ACE auf {}", on.join(", "))))
                .collect(),
        }
    }
}

// ---------------------------------------------------------------- PRIV-013

pub struct DisplaySpecifierMenus;

static PRIV_013: CheckMeta = CheckMeta {
    id: "PRIV-013",
    title: "Kontextmenü-Erweiterungen für Administratoren zeigen außerhalb von SYSVOL",
    category: Category::PrivilegedAccounts,
    rationale: "Über adminContextMenu in den DisplaySpecifiers lassen sich Programme in die \
                Kontextmenüs der AD-Verwaltungswerkzeuge einhängen. Zeigt ein Eintrag auf einen \
                Netzwerkpfad außerhalb von SYSVOL, führt jeder Administrator beim Aufruf Code \
                von dort aus; wer die Freigabe oder den Eintrag ändern kann, erreicht Tier 0.",
    recommendation: "Einträge prüfen und entfernen, wenn sie nicht bekannt sind (Änderungsdatum und \
                     Ersteller des Objekts klären). Notwendige Werkzeuge lokal oder aus SYSVOL \
                     bereitstellen.",
    references: &[REF_ADMIN_MENU],
};

/// "<order>,<text>,<command>": any UNC or URL path not below \\<domain|forest|netbios>\sysvol\.
fn outside_sysvol(value: &str, trusted: &[String]) -> bool {
    // Windows accepts forward slashes too.
    let cmd = value.splitn(3, ',').nth(2).unwrap_or(value).to_ascii_lowercase().replace('/', "\\");
    cmd.split("\\\\").skip(1).any(|path| {
        !trusted.iter().any(|h| path.strip_prefix(h.as_str()).is_some_and(|rest| rest.starts_with("\\sysvol\\")))
    })
}

impl Check for DisplaySpecifierMenus {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_013
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(menus) = &ctx.snap.misc.display_specifier_menus else {
            return Outcome::NotApplicable("DisplaySpecifiers nicht erfasst (älterer Snapshot oder nicht lesbar).".into());
        };
        let d = &ctx.snap.domain;
        let trusted: Vec<String> = [Some(d.dns_name.as_str()), Some(ctx.snap.forest.root_domain_dns.as_str()), d.netbios_name.as_deref()]
            .into_iter()
            .flatten()
            .map(str::to_ascii_lowercase)
            .collect();
        let affected: Vec<_> = menus
            .iter()
            .filter(|m| outside_sysvol(&m.value, &trusted))
            .map(|m| AffectedObject::new(m.dn.clone(), m.dn.clone(), m.value.clone()))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!("{} adminContextMenu-Einträge verweisen auf Netzwerkpfade außerhalb von SYSVOL.", affected.len()),
            affected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::Gpo;
    use crate::model::GroupPolicy;
    use crate::model::misc::DisplayMenu;
    use crate::model::sd::build;
    use crate::model::Snapshot;

    fn run(c: &dyn Check, snap: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        c.run(&Context::new(snap, &t))
    }

    #[test]
    fn smartcard_rotation() {
        let mut snap = base();
        assert!(matches!(run(&SmartcardPwdRotation, &snap), Outcome::NotApplicable(_)));
        snap.misc.smartcard_pwd_rotation = Some(false);
        assert!(matches!(run(&SmartcardPwdRotation, &snap), Outcome::NotApplicable(_))); // keine Smartcard-Konten
        let mut sc = user("sc", 1500);
        sc.uac |= uac::SMARTCARD_REQUIRED;
        snap.accounts.push(sc);
        assert!(matches!(run(&SmartcardPwdRotation, &snap), Outcome::Finding { severity: Severity::Low, .. }));
        snap.misc.smartcard_pwd_rotation = Some(true);
        assert_eq!(run(&SmartcardPwdRotation, &snap), Outcome::Pass);
        snap.misc.smartcard_pwd_rotation = Some(false);
        snap.domain.functional_level = Some(6);
        assert!(matches!(run(&SmartcardPwdRotation, &snap), Outcome::NotApplicable(_)));
    }

    #[test]
    fn unauthenticated_bind() {
        let mut snap = base();
        assert!(matches!(run(&UnauthenticatedBind, &snap), Outcome::NotApplicable(_)));
        snap.misc.deny_unauthenticated_bind = Some(false);
        assert!(matches!(run(&UnauthenticatedBind, &snap), Outcome::Finding { severity: Severity::Info, .. }));
        snap.misc.deny_unauthenticated_bind = Some(true);
        assert_eq!(run(&UnauthenticatedBind, &snap), Outcome::Pass);
    }

    #[test]
    fn ntfrs() {
        let mut snap = base();
        snap.misc.sysvol_uses_frs = Some(true);
        assert!(matches!(run(&NtfrsSysvol, &snap), Outcome::NotApplicable(_))); // keine DCs im Fixture
        for i in 0..2 {
            let mut dc = computer(&format!("DC{i}"), 1000 + i);
            dc.uac = uac::SERVER_TRUST_ACCOUNT;
            dc.primary_group_rid = Some(crate::model::sid::well_known::RID_DOMAIN_CONTROLLERS);
            snap.accounts.push(dc);
        }
        assert!(matches!(run(&NtfrsSysvol, &snap), Outcome::Finding { severity: Severity::Medium, .. }));
        for (flags, want) in [(0, Severity::Medium), (16, Severity::Medium), (32, Severity::Low), (48, Severity::Info)] {
            snap.misc.dfsr_migration_flags = Some(flags);
            assert!(matches!(run(&NtfrsSysvol, &snap), Outcome::Finding { severity, .. } if severity == want));
        }
        snap.misc.sysvol_uses_frs = Some(false);
        assert_eq!(run(&NtfrsSysvol, &snap), Outcome::Pass);
    }

    #[test]
    fn java() {
        let mut snap = base();
        assert!(matches!(run(&JavaSchema, &snap), Outcome::NotApplicable(_)));
        snap.misc.java_schema = Some(vec![]);
        assert_eq!(run(&JavaSchema, &snap), Outcome::Pass);
        snap.misc.java_schema = Some(vec!["javaClassName".into()]);
        let Outcome::Finding { affected, .. } = run(&JavaSchema, &snap) else { panic!() };
        assert_eq!(affected[0].name, "javaClassName");
    }

    #[test]
    fn unresolved_sids() {
        let mut snap = base();
        assert!(matches!(run(&UnresolvedSidAces, &snap), Outcome::NotApplicable(_)));
        let known = dom_sid().with_rid(500);
        let ghost = dom_sid().with_rid(4711);
        let foreign = Sid::new(5, &[21, 99, 98, 97, 1200]);
        let sd = build::sd(&known, &[build::allow(&known, 1), build::allow(&ghost, 1), build::allow(&foreign, 1)]);
        snap.domain.security_descriptor = Some(Bytes(sd));
        snap.group_policy = Some(GroupPolicy {
            gpos: vec![Gpo {
                guid: "{G}".into(),
                name: Some("Test".into()),
                dn: "CN={G}".into(),
                security_descriptor: Some(Bytes(build::sd(&known, &[build::allow(&ghost, 1)]))),
            }],
            ..Default::default()
        });
        let Outcome::Finding { affected, .. } = run(&UnresolvedSidAces, &snap) else { panic!() };
        assert_eq!(affected.len(), 1); // Fremd-SID wird nicht gemeldet
        assert!(affected[0].detail.contains("Domänenobjekt") && affected[0].detail.contains("GPO Test"));
        snap.domain.security_descriptor = None;
        snap.group_policy = None;
        snap.domain.admin_sd_holder_sd = Some(Bytes(build::sd(&known, &[build::allow(&known, 1)])));
        assert_eq!(run(&UnresolvedSidAces, &snap), Outcome::Pass);
    }

    #[test]
    fn display_specifier() {
        let mut snap = base();
        assert!(matches!(run(&DisplaySpecifierMenus, &snap), Outcome::NotApplicable(_)));
        let m = |v: &str| DisplayMenu { dn: "CN=user-Display,CN=409".into(), value: v.into() };
        snap.misc.display_specifier_menus = Some(vec![m("2,Tool,\\\\CORP.example\\SYSVOL\\corp.example\\tool.exe"), m("3,Local,notepad.exe")]);
        assert_eq!(run(&DisplaySpecifierMenus, &snap), Outcome::Pass);
        snap.misc.display_specifier_menus = Some(vec![m("2,Evil,\\\\fileserver\\share\\a.exe")]);
        assert!(matches!(run(&DisplaySpecifierMenus, &snap), Outcome::Finding { severity: Severity::Medium, .. }));
    }

    #[test]
    fn sysvol_allowlist_cannot_be_bypassed() {
        let trusted = vec!["corp.example".to_owned()];
        let out = |cmd: &str| outside_sysvol(&format!("1,x,{cmd}"), &trusted);
        assert!(!out(r"\\corp.example\SYSVOL\tool.exe"));
        assert!(out(r"\\evil\s\a.exe \\corp.example\sysvol\x"));
        assert!(out(r"\\corp.example\sysvol-evil\a.exe"));
        assert!(out("//evil/share/a.exe"));
        assert!(out("http://evil/a.hta"));
    }
}
