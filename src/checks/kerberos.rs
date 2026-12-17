//! Category "Kerberos und Delegation" (M2 part: roasting surface).
//! Purely attribute-based: no tickets are requested.

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity, pwd_age_text};
use crate::model::flags::{enc_types, uac};
use crate::model::sid::well_known::RID_KRBTGT;
use crate::model::{Account, AccountKind};

const REF_GMSA: &str = "https://learn.microsoft.com/de-de/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview";
const REF_UAC: &str = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties";
const REF_ENCTYPES: &str = "https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/decrypting-the-selection-of-supported-kerberos-encryption-types/1628797";

fn enc_text(a: &Account) -> &'static str {
    match a.supported_enc_types {
        None | Some(0) => "Verschlüsselung: Standard (RC4 möglich)",
        Some(e) if e & enc_types::AES_ANY == 0 => "Verschlüsselung: nur RC4/DES",
        Some(_) => "AES aktiviert",
    }
}

fn spn_text(a: &Account) -> String {
    let mut s = a.spns.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if a.spns.len() > 3 {
        s.push_str(&format!(" (+{})", a.spns.len() - 3));
    }
    s
}

/// Enabled user accounts with SPN (gMSA/computers excluded: random 120-char passwords).
fn roastable<'a>(
    ctx: &'a Context<'a>,
    privileged: bool,
) -> impl Iterator<Item = (usize, &'a Account)> + 'a {
    ctx.accounts().filter(move |(i, a)| {
        a.kind == AccountKind::User
            && a.is_enabled()
            && !a.spns.is_empty()
            && a.rid() != Some(RID_KRBTGT)
            && ctx.is_privileged(*i) == privileged
    })
}

fn roast_detail(ctx: &Context<'_>, a: &Account) -> String {
    format!("SPN: {}; {}; {}", spn_text(a), pwd_age_text(ctx, a), enc_text(a))
}

const ROAST_RATIONALE: &str = "Jeder authentifizierte Benutzer kann für Konten mit SPN ein \
    Service-Ticket anfordern, das mit dem Kennwort-Hash des Kontos verschlüsselt ist, und es \
    offline knacken (Kerberoasting). Bei Benutzerkonten mit menschlich gewähltem Kennwort und \
    RC4 ist das oft in Stunden möglich.";

// ---------------------------------------------------------------- KRB-001

pub struct PrivilegedKerberoastable;

static KRB_001: CheckMeta = CheckMeta {
    id: "KRB-001",
    title: "Privilegierte Benutzerkonten mit SPN (Kerberoasting)",
    category: Category::KerberosDelegation,
    rationale: ROAST_RATIONALE,
    recommendation: "SPNs von privilegierten Konten entfernen. Dienste mit gMSA betreiben und \
                     Dienstkonten aus privilegierten Gruppen nehmen. Übergangsweise: Kennwort \
                     ≥ 25 zufällige Zeichen und msDS-SupportedEncryptionTypes nur AES (0x18).",
    references: &[REF_GMSA, REF_ENCTYPES, "ANSSI: vuln1_spn_priv"],
};

impl Check for PrivilegedKerberoastable {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_001
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let affected: Vec<_> = roastable(ctx, true)
            .map(|(_, a)| AffectedObject::account(a, roast_detail(ctx, a)))
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::High,
            summary: format!(
                "{} privilegierte Benutzerkonten mit SPN – ein geknacktes Kennwort bedeutet \
                 Domänenkompromittierung.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- KRB-002

pub struct UnprivilegedKerberoastable;

static KRB_002: CheckMeta = CheckMeta {
    id: "KRB-002",
    title: "Nicht privilegierte Benutzerkonten mit SPN (Kerberoasting)",
    category: Category::KerberosDelegation,
    rationale: ROAST_RATIONALE,
    recommendation: "Dienstkonten auf gMSA umstellen. Wo nicht möglich: lange zufällige \
                     Kennwörter (≥ 25 Zeichen), regelmäßiger Wechsel, nur AES erlauben. \
                     Nicht mehr benötigte SPNs entfernen.",
    references: &[REF_GMSA, REF_ENCTYPES],
};

impl Check for UnprivilegedKerberoastable {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_002
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let max_age = i64::from(ctx.thresholds.privileged_password_max_age_days);
        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for (_, a) in roastable(ctx, false) {
            if a.pwd_last_set.is_none_or(|t| ctx.age_days(t) > max_age) {
                severity = Severity::Medium;
            }
            affected.push(AffectedObject::account(a, roast_detail(ctx, a)));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} aktivierte Benutzerkonten mit SPN. Mittel, sobald ein Kennwort älter als \
                 {max_age} Tage ist.",
                affected.len()
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- KRB-003

pub struct AsRepRoastable;

static KRB_003: CheckMeta = CheckMeta {
    id: "KRB-003",
    title: "Konten ohne Kerberos-Vorauthentifizierung (AS-REP-Roasting)",
    category: Category::KerberosDelegation,
    rationale: "Mit DONT_REQ_PREAUTH liefert der KDC jedem – auch ohne Anmeldung – eine mit dem \
                Kennwort-Hash verschlüsselte Antwort, die offline geknackt werden kann.",
    recommendation: "„Keine Kerberos-Vorauthentifizierung erforderlich“ entfernen. Wird es für \
                     Altanwendungen benötigt: Kennwort ≥ 25 zufällige Zeichen und Konto ohne \
                     Rechte.",
    references: &[
        REF_UAC,
        "ANSSI: vuln1_kerberos_properties_preauth_priv",
        "ANSSI: vuln2_kerberos_properties_preauth",
    ],
};

impl Check for AsRepRoastable {
    fn meta(&self) -> &'static CheckMeta {
        &KRB_003
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut severity = Severity::High;
        let mut affected = Vec::new();
        for (i, a) in ctx.accounts() {
            if !a.is_enabled() || !a.has_flag(uac::DONT_REQ_PREAUTH) {
                continue;
            }
            let mut detail = pwd_age_text(ctx, a);
            if ctx.is_privileged(i) {
                severity = Severity::Critical;
                detail = format!(
                    "PRIVILEGIERT ({}); {detail}",
                    ctx.privileged_groups_of(i).join(", ")
                );
            }
            affected.push(AffectedObject::account(a, detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} aktivierte Konten ohne Kerberos-Vorauthentifizierung.",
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
    use crate::model::sid::well_known as wk;

    fn run(check: &dyn Check, snap: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        check.run(&Context::new(snap, &t))
    }

    fn svc(sam: &str, rid: u32, age: i64) -> Account {
        let mut a = user(sam, rid);
        a.spns = vec![format!("HTTP/{sam}.corp.example")];
        a.pwd_last_set = Some(days_ago(age));
        a
    }

    #[test]
    fn kerberoasting_split_by_privilege() {
        let mut snap = base();
        let p = svc("svc_admin", 2000, 30);
        let u_new = svc("svc_web", 2001, 30);
        let mut u_old = svc("svc_sql", 2002, 900);
        u_old.supported_enc_types = Some(enc_types::RC4_HMAC);
        let mut disabled = svc("svc_dead", 2003, 900);
        disabled.uac |= uac::ACCOUNTDISABLE;
        let mut gmsa = svc("gmsa_app$", 2004, 900);
        gmsa.kind = AccountKind::GroupManagedServiceAccount;
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&p.dn]);
        snap.accounts.extend([p, u_new, u_old, disabled, gmsa]);

        let Outcome::Finding { severity, affected, .. } = run(&PrivilegedKerberoastable, &snap)
        else {
            panic!("KRB-001 erwartet")
        };
        assert_eq!(severity, Severity::High);
        assert_eq!(affected.len(), 1);
        assert_eq!(affected[0].name, "svc_admin");

        let Outcome::Finding { severity, affected, .. } = run(&UnprivilegedKerberoastable, &snap)
        else {
            panic!("KRB-002 erwartet")
        };
        assert_eq!(severity, Severity::Medium);
        let names: Vec<_> = affected.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, vec!["svc_web", "svc_sql"]);
        assert!(affected[1].detail.contains("nur RC4"));
        // krbtgt (has kadmin/changepw SPN in base) is never listed.
    }

    #[test]
    fn kerberoasting_recent_only_is_low() {
        let mut snap = base();
        snap.accounts.push(svc("svc_web", 2001, 30));
        let Outcome::Finding { severity, .. } = run(&UnprivilegedKerberoastable, &snap) else {
            panic!("KRB-002 erwartet")
        };
        assert_eq!(severity, Severity::Low);
        assert_eq!(run(&PrivilegedKerberoastable, &snap), Outcome::Pass);
    }

    #[test]
    fn asrep_privileged_is_critical() {
        let mut snap = base();
        assert_eq!(run(&AsRepRoastable, &snap), Outcome::Pass);
        let mut a = user("legacy", 2100);
        a.uac |= uac::DONT_REQ_PREAUTH;
        snap.accounts.push(a.clone());
        let Outcome::Finding { severity, .. } = run(&AsRepRoastable, &snap) else {
            panic!("KRB-003 erwartet")
        };
        assert_eq!(severity, Severity::High);
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&a.dn]);
        let Outcome::Finding { severity, affected, .. } = run(&AsRepRoastable, &snap) else {
            panic!("KRB-003 erwartet")
        };
        assert_eq!(severity, Severity::Critical);
        assert!(affected[0].detail.starts_with("PRIVILEGIERT"));
    }
}
