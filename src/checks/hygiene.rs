//! Category "Konto-Hygiene" (M2 part).

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::AccountKind;
use crate::model::flags::uac;

const REF_UAC: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties";

// ---------------------------------------------------------------- HYG-001

pub struct PasswordNotRequired;

static HYG_001: CheckMeta = CheckMeta {
    id: "HYG-001",
    title: "Konten mit PASSWD_NOTREQD (Kennwort nicht erforderlich)",
    category: Category::AccountHygiene,
    rationale: "Mit PASSWD_NOTREQD darf das Kennwort leer sein, unabhängig von der \
                Kennwortrichtlinie. Ein leeres Kennwort erlaubt Anmeldung ohne Kenntnis von \
                Anmeldedaten. Computerkonten sind ausgenommen: Sie erhalten das Flag bei \
                Vorab-Anlage oft standardmäßig und setzen ihr Kennwort beim Domänenbeitritt.",
    recommendation: "Flag entfernen (Set-ADUser <name> -PasswordNotRequired $false) und \
                     anschließend ein Kennwort setzen. Ursache prüfen (Provisionierungsskripte, \
                     Migrationstools).",
    references: &[REF_UAC],
};

impl Check for PasswordNotRequired {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_001
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::Medium;
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            if matches!(a.kind, AccountKind::Computer | AccountKind::Trust)
                || !a.is_enabled()
                || !a.has_flag(uac::PASSWD_NOTREQD)
            {
                continue;
            }
            let detail = if ctx.is_privileged(i) {
                severity = Severity::High;
                format!("PRIVILEGIERT ({})", ctx.privileged_groups_of(i).join(", "))
            } else {
                String::new()
            };
            affected.push(AffectedObject::account(a, detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} aktivierte Konten dürfen ein leeres Kennwort haben.",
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
    use crate::model::sid::well_known as wk;

    #[test]
    fn passwd_notreqd() {
        let mut snap = base();
        let t = Thresholds::default();
        // Disabled Guest in base() has the flag: must not count.
        assert_eq!(PasswordNotRequired.run(&Context::new(&snap, &t)), Outcome::Pass);

        let mut u = user("import01", 3000);
        u.uac |= uac::PASSWD_NOTREQD;
        let mut c = computer("PRESTAGED", 3001);
        c.uac |= uac::PASSWD_NOTREQD;
        snap.accounts.extend([u.clone(), c]);
        let Outcome::Finding { severity, affected, .. } =
            PasswordNotRequired.run(&Context::new(&snap, &t))
        else {
            panic!("Befund erwartet")
        };
        assert_eq!(severity, Severity::Medium);
        assert_eq!(affected.len(), 1);

        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&u.dn]);
        let Outcome::Finding { severity, .. } = PasswordNotRequired.run(&Context::new(&snap, &t))
        else {
            panic!("Befund erwartet")
        };
        assert_eq!(severity, Severity::High);
    }
}
