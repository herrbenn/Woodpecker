//! Category "Gruppenrichtlinien (GPO/SYSVOL)": findings from the SYSVOL scan.

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};

const REF_MS14_025: &str = "https://learn.microsoft.com/de-de/security-updates/securitybulletins/2014/ms14-025";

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
                    g.gpo.clone(),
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

        snap.sysvol = Some(Sysvol { files_scanned: 3, unreadable: 0, gpp_passwords: vec![] });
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
}
