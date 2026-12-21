//! DOM-031..034 (trusts, schema classes), HYG-018/019 (name confusion), PRIV-014 (admin mail).

use std::collections::HashMap;

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::flags::{enc_types, trust_attributes as ta, trust_direction, trust_type};
use crate::model::{AccountKind, Trust};

const REF_TRUST: &str = "https://learn.microsoft.com/de-de/entra/identity/domain-services/concepts-forest-trust";
const REF_PINGCASTLE: &str = "https://www.pingcastle.com/PingCastleFiles/ad_hc_rules_list.html";

fn finding(severity: Severity, summary: String, affected: Vec<AffectedObject>) -> Outcome {
    if affected.is_empty() {
        return Outcome::Pass;
    }
    Outcome::Finding { severity, summary: format!("{} {summary}", affected.len()), affected }
}

fn trusts<'a>(ctx: &'a Context<'_>) -> impl Iterator<Item = &'a Trust> {
    ctx.snap.trusts.iter().filter(|t| t.direction != trust_direction::DISABLED)
}

macro_rules! check {
    ($name:ident, $meta:ident, $id:literal, $title:literal, $cat:ident, $why:literal, $fix:literal, |$ctx:ident| $body:block) => {
        pub struct $name;
        static $meta: CheckMeta = CheckMeta {
            id: $id,
            title: $title,
            category: Category::$cat,
            rationale: $why,
            recommendation: $fix,
            references: &[REF_PINGCASTLE, REF_TRUST],
        };
        impl Check for $name {
            fn meta(&self) -> &'static CheckMeta {
                &$meta
            }
            fn run(&self, $ctx: &Context<'_>) -> Outcome $body
        }
    };
}

check!(TrustWithoutAes, DOM_031, "DOM-031", "Vertrauensstellung ohne AES-Verschlüsselung", DomainConfiguration,
    "Ohne AES werden Verweistickets über den Trust mit RC4 verschlüsselt und lassen sich leichter offline angreifen.",
    "In den Eigenschaften der Vertrauensstellung AES aktivieren (ksetup /setenctypeattr) und das Trust-Kennwort erneuern.",
    |ctx| {
        let external: Vec<_> = trusts(ctx).filter(|t| t.attributes & ta::WITHIN_FOREST == 0).collect();
        if external.iter().any(|t| t.supported_enc_types.is_none()) {
            return Outcome::NotApplicable("Verschlüsselungstypen der Trusts nicht erfasst (älterer Snapshot).".into());
        }
        let affected = external
            .iter()
            .filter(|t| t.supported_enc_types.is_some_and(|e| e & enc_types::AES_ANY == 0))
            .map(|t| AffectedObject::new(t.partner.clone(), String::new(), "kein AES in msDS-SupportedEncryptionTypes"))
            .collect();
        finding(Severity::Low, "Vertrauensstellungen ohne AES.".into(), affected)
    });

check!(StaleTrustSecret, DOM_032, "DOM-032", "Trust-Kennwort wird nicht erneuert", DomainConfiguration,
    "Das Trust-Kennwort wird normalerweise alle 30 Tage gewechselt. Bleibt das Objekt länger als 40 Tage unverändert, ist der Trust vermutlich verwaist oder gestört; ein abgeflossenes Kennwort bleibt gültig.",
    "Prüfen, ob der Trust noch gebraucht wird; sonst entfernen, andernfalls mit netdom trust /resetOneSide erneuern.",
    |ctx| {
        // 5 = Entra ID (Azure AD) trust, not rotated like a domain trust.
        let relevant: Vec<_> = trusts(ctx).filter(|t| t.trust_type != 5).collect();
        if relevant.iter().any(|t| t.when_changed.is_none()) {
            return Outcome::NotApplicable("Änderungsdatum der Trusts nicht erfasst (älterer Snapshot).".into());
        }
        let affected = relevant
            .iter()
            .filter_map(|t| {
                let age = ctx.age_days(t.when_changed?);
                (age > 40).then(|| AffectedObject::new(t.partner.clone(), String::new(), format!("seit {age} Tagen unverändert")))
            })
            .collect();
        finding(Severity::Low, "Vertrauensstellungen mit altem Kennwort.".into(), affected)
    });

check!(DownlevelTrust, DOM_033, "DOM-033", "Vertrauensstellung zu einer NT4-Domäne (Downlevel)", DomainConfiguration,
    "Downlevel-Trusts kennen kein Kerberos, nur NTLM, und stammen aus einer nicht mehr unterstützten Welt.",
    "Den Trust entfernen oder die Partnerdomäne auf ein unterstütztes Active Directory migrieren.",
    |ctx| {
        let affected = trusts(ctx)
            .filter(|t| t.trust_type == trust_type::DOWNLEVEL)
            .map(|t| AffectedObject::new(t.partner.clone(), String::new(), "trustType 1"))
            .collect();
        finding(Severity::Medium, "Downlevel-Vertrauensstellungen.".into(), affected)
    });

check!(ContainerClasses, DOM_034, "DOM-034", "Schema-Klassen erlauben beliebige Unterobjekte unter Computern/Benutzern", DomainConfiguration,
    "Eine von container abgeleitete Klasse, die unter Computern oder Benutzern angelegt werden darf, lässt deren Ersteller beliebige Objekte darunter erzeugen (CVE-2021-34470, Exchange-Schema).",
    "Aktuelle Exchange-Schemaupdates einspielen bzw. computer/user aus possSuperiors der Klasse entfernen.",
    |ctx| {
        let Some(names) = &ctx.snap.misc.container_classes else {
            return Outcome::NotApplicable("Schema nicht erfasst (älterer Snapshot oder nicht lesbar).".into());
        };
        let affected = names.iter().map(|n| AffectedObject::new(n.clone(), String::new(), "possSuperiors: computer/user")).collect();
        finding(Severity::High, "verwundbare Schema-Klassen.".into(), affected)
    });

check!(DnsHostnameMismatch, HYG_018, "HYG-018", "dNSHostName passt nicht zum Computerkonto", AccountHygiene,
    "Weicht der Hostname vom Kontonamen ab, kann das auf Zertifikats-Spoofing (CVE-2022-26923) oder ein falsch umbenanntes Konto hinweisen.",
    "Konto prüfen: dNSHostName korrigieren oder das Konto entfernen.",
    |ctx| {
        let affected = ctx
            .accounts()
            .filter(|(_, a)| a.kind == AccountKind::Computer && a.is_enabled())
            .filter_map(|(_, a)| {
                let host = a.dns_host_name.as_deref()?;
                let label = host.split('.').next()?.to_ascii_lowercase();
                let name = a.sam.trim_end_matches('$').to_ascii_lowercase();
                // sAMAccountName keeps at most 15 characters of a longer host name.
                let truncated = name.len() == 15 && label.starts_with(&name);
                (label != name && !truncated).then(|| AffectedObject::account(a, host.to_owned()))
            })
            .collect();
        finding(Severity::Medium, "Computerkonten mit abweichendem Hostnamen.".into(), affected)
    });

check!(UpnSamCollision, HYG_019, "HYG-019", "UPN-Präfix gleicht dem Anmeldenamen eines anderen Kontos", AccountHygiene,
    "Meldet sich jemand nur mit dem Namen an, ist unklar, welches Konto gemeint ist; das lässt sich für Verwechslungsangriffe nutzen.",
    "userPrincipalName oder sAMAccountName eindeutig machen.",
    |ctx| {
        let by_sam: HashMap<String, &str> =
            ctx.accounts().map(|(_, a)| (a.sam.to_ascii_lowercase(), a.sam.as_str())).collect();
        let affected = ctx
            .accounts()
            .filter_map(|(_, a)| {
                let prefix = a.upn.as_deref()?.split('@').next()?.to_ascii_lowercase();
                let other = by_sam.get(&prefix)?;
                (*other != a.sam).then(|| AffectedObject::account(a, format!("UPN-Präfix = Konto {other}")))
            })
            .collect();
        finding(Severity::Low, "Konten mit kollidierendem UPN.".into(), affected)
    });

check!(AdminWithMail, PRIV_014, "PRIV-014", "Privilegierte Konten mit E-Mail-Adresse", PrivilegedAccounts,
    "Admin-Konten mit Postfach sind direkt per Phishing erreichbar.",
    "Für E-Mail ein getrenntes, nicht privilegiertes Konto verwenden und mail am Admin-Konto entfernen.",
    |ctx| {
        let admins: Vec<_> = ctx
            .privileged_accounts()
            .filter(|(_, a)| a.kind == AccountKind::User && a.is_enabled())
            .collect();
        if admins.iter().any(|(_, a)| a.has_mail.is_none()) {
            return Outcome::NotApplicable("mail-Attribut nicht erfasst (älterer Snapshot).".into());
        }
        let affected = admins
            .iter()
            .filter(|(_, a)| a.has_mail == Some(true))
            .map(|(_, a)| AffectedObject::account(a, "mail gesetzt"))
            .collect();
        finding(Severity::Low, "privilegierte Konten mit E-Mail-Adresse.".into(), affected)
    });

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::*;
    use crate::config::Thresholds;
    use crate::model::Snapshot;

    fn run(c: &dyn Check, s: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        c.run(&Context::new(s, &t))
    }

    fn found(o: &Outcome) -> usize {
        match o {
            Outcome::Finding { affected, .. } => affected.len(),
            _ => 0,
        }
    }

    #[test]
    fn trust_checks() {
        let mut s = base();
        s.trusts.push(Trust {
            partner: "old.example".into(),
            flat_name: None,
            direction: trust_direction::OUTBOUND,
            trust_type: trust_type::DOWNLEVEL,
            attributes: 0,
            sid: None,
            when_created: None,
            supported_enc_types: None,
            when_changed: None,
        });
        assert!(matches!(run(&TrustWithoutAes, &s), Outcome::NotApplicable(_)));
        assert!(matches!(run(&StaleTrustSecret, &s), Outcome::NotApplicable(_)));
        assert_eq!(found(&run(&DownlevelTrust, &s)), 1);
        s.trusts[0].supported_enc_types = Some(0);
        s.trusts[0].when_changed = Some(days_ago(90));
        assert_eq!(found(&run(&TrustWithoutAes, &s)), 1);
        assert_eq!(found(&run(&StaleTrustSecret, &s)), 1);
        s.trusts[0].supported_enc_types = Some(enc_types::AES_ANY);
        s.trusts[0].when_changed = Some(days_ago(10));
        assert_eq!(run(&TrustWithoutAes, &s), Outcome::Pass);
        assert_eq!(run(&StaleTrustSecret, &s), Outcome::Pass);
    }

    #[test]
    fn schema_classes() {
        let mut s = base();
        assert!(matches!(run(&ContainerClasses, &s), Outcome::NotApplicable(_)));
        s.misc.container_classes = Some(vec!["msExchStorageGroup".into()]);
        assert_eq!(found(&run(&ContainerClasses, &s)), 1);
    }

    #[test]
    fn name_checks() {
        let mut s = base();
        let mut ok = computer("LONGHOSTNAME123", 2001);
        ok.dns_host_name = Some("longhostname12345.corp.example".into());
        let mut bad = computer("WS1", 2002);
        bad.dns_host_name = Some("dc01.corp.example".into());
        let mut u = user("bob", 2003);
        u.upn = Some("Administrator@corp.example".into());
        s.accounts.extend([ok, bad, u]);
        assert_eq!(found(&run(&DnsHostnameMismatch, &s)), 1);
        assert_eq!(found(&run(&UpnSamCollision, &s)), 1);
    }

    #[test]
    fn admin_mail() {
        let mut s = base();
        assert!(matches!(run(&AdminWithMail, &s), Outcome::NotApplicable(_)));
        for a in &mut s.accounts {
            a.has_mail = Some(false);
        }
        assert_eq!(run(&AdminWithMail, &s), Outcome::Pass);
        let i = idx(&s, "Administrator");
        s.accounts[i].has_mail = Some(true);
        assert_eq!(found(&run(&AdminWithMail, &s)), 1);
    }
}
