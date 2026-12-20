//! Category "Gruppenrichtlinien (GPO/SYSVOL)": findings from the SYSVOL scan.

use super::acl::{Target, TargetObj, rights_outcome};
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};

const REF_MS14_025: &str = "https://learn.microsoft.com/de-de/security-updates/securitybulletins/2014/ms14-025";
const REF_SCRIPTS: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/manage/understand-sysvol";
const REF_GPO_ACL: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory";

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
            return Outcome::Pass;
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
            return if s.unreadable > 0 && s.files_scanned == 0 {
                Outcome::NotApplicable(format!("{} Ordner/Dateien in SYSVOL nicht lesbar.", s.unreadable))
            } else {
                Outcome::Pass
            };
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
