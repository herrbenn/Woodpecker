//! PRIV-016 (DnsAdmins), PKI-012 (enrollment over HTTP), HYG-022 (duplicate SPNs).

use std::collections::BTreeMap;

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};

const REF: &str = "https://www.pingcastle.com/PingCastleFiles/ad_hc_rules_list.html";

fn outcome(severity: Severity, summary: &str, affected: Vec<AffectedObject>) -> Outcome {
    if affected.is_empty() {
        return Outcome::Pass;
    }
    Outcome::Finding { severity, summary: format!("{} {summary}", affected.len()), affected }
}

pub struct DnsAdmins;

static PRIV_016: CheckMeta = CheckMeta {
    id: "PRIV-016",
    title: "Mitglieder der Gruppe DnsAdmins",
    category: Category::PrivilegedAccounts,
    rationale: "DnsAdmins können den DNS-Dienst auf Domain Controllern steuern; über Plug-in-DLLs \
                oder DNS-Einträge führt das zur Übernahme der Domäne.",
    recommendation: "Die Gruppe leeren und DNS-Verwaltung gezielt an Tier-0-Konten vergeben.",
    references: &[REF],
};

impl Check for DnsAdmins {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_016
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(group) = ctx.snap.groups.iter().position(|g| g.sam.eq_ignore_ascii_case("DnsAdmins")) else {
            return Outcome::NotApplicable("Keine Gruppe DnsAdmins (kein AD-integriertes DNS).".into());
        };
        let members = ctx.members_recursive(group);
        let mut affected: Vec<_> = members
            .accounts
            .iter()
            .filter_map(|&i| ctx.snap.accounts.get(i))
            .map(|a| AffectedObject::account(a, "Mitglied von DnsAdmins"))
            .collect();
        affected.extend(
            members.foreign.iter().map(|s| AffectedObject::new(s.to_string(), String::new(), "Mitglied aus anderer Domäne")),
        );
        outcome(Severity::Medium, "Mitglieder in DnsAdmins.", affected)
    }
}

pub struct HttpEnrollment;

static PKI_012: CheckMeta = CheckMeta {
    id: "PKI-012",
    title: "Zertifikatregistrierung über unverschlüsseltes HTTP",
    category: Category::Pki,
    rationale: "Ein Registrierungsdienst über HTTP lässt sich per NTLM-Relay missbrauchen, um \
                Zertifikate für fremde Konten zu erhalten (ESC8).",
    recommendation: "Nur HTTPS mit Extended Protection anbieten oder den Dienst entfernen. \
                     Die klassische Webregistrierung (/certsrv) steht nicht in AD und muss auf \
                     dem CA-Server geprüft werden.",
    references: &["https://support.microsoft.com/help/5005413"],
};

impl Check for HttpEnrollment {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_012
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(pki) = ctx.snap.pki.as_ref().filter(|p| !p.authorities.is_empty()) else {
            return Outcome::NotApplicable("Keine Unternehmens-CA erfasst.".into());
        };
        if pki.authorities.iter().any(|c| c.enrollment_urls.is_none()) {
            return Outcome::NotApplicable("Registrierungsdienste nicht erfasst (älterer Snapshot).".into());
        }
        let affected = pki
            .authorities
            .iter()
            .flat_map(|c| c.enrollment_urls.iter().flatten().map(move |u| (c, u)))
            .filter(|(_, u)| u.to_ascii_lowercase().starts_with("http://"))
            .map(|(c, u)| AffectedObject::new(c.name.clone(), c.dn.clone(), u.clone()))
            .collect();
        outcome(Severity::High, "Registrierungsdienste über HTTP.", affected)
    }
}

pub struct DuplicateSpns;

static HYG_022: CheckMeta = CheckMeta {
    id: "HYG-022",
    title: "Doppelt vergebene SPNs",
    category: Category::AccountHygiene,
    rationale: "Tragen mehrere Konten denselben SPN, schlägt Kerberos fehl und die Anmeldung fällt \
                auf NTLM zurück.",
    recommendation: "Den SPN am falschen Konto entfernen (setspn -X zeigt Duplikate).",
    references: &[REF],
};

impl Check for DuplicateSpns {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_022
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut owners: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for (_, a) in ctx.accounts() {
            // krbtgt accounts share kadmin/changepw by design.
            for spn in a.spns.iter().filter(|s| !s.eq_ignore_ascii_case("kadmin/changepw")) {
                let list = owners.entry(spn.to_ascii_lowercase()).or_default();
                if !list.contains(&a.sam.as_str()) {
                    list.push(&a.sam);
                }
            }
        }
        let affected = owners
            .into_iter()
            .filter(|(_, l)| l.len() > 1)
            .map(|(spn, l)| AffectedObject::new(spn, String::new(), l.join(", ")))
            .collect();
        outcome(Severity::Low, "SPNs sind mehrfach vergeben.", affected)
    }
}

pub struct FakedPasswordChange;

static HYG_023: CheckMeta = CheckMeta {
    id: "HYG-023",
    title: "Kennwortalter zurückgesetzt ohne neues Kennwort",
    category: Category::AccountHygiene,
    rationale: "pwdLastSet ist jünger als der Kennwort-Hash: etwa durch Setzen und Entfernen von \
                „Kennwort bei nächster Anmeldung ändern“. Altersprüfungen sehen dann ein frisches \
                Kennwort, obwohl es das alte ist.",
    recommendation: "Ein echtes Kennwort-Zurücksetzen erzwingen und die Ursache klären.",
    references: &[REF],
};

impl Check for FakedPasswordChange {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_023
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(dns) = &ctx.snap.misc.faked_pwd_changes else {
            return Outcome::NotApplicable("Replikationsmetadaten nicht erfasst.".into());
        };
        let mut severity = Severity::Low;
        let affected = dns
            .iter()
            .filter_map(|dn| ctx.account_index_by_dn(dn))
            .filter_map(|i| {
                if ctx.is_privileged(i) {
                    severity = Severity::Medium;
                }
                ctx.snap.accounts.get(i)
            })
            .map(|a| AffectedObject::account(a, "pwdLastSet jünger als unicodePwd"))
            .collect();
        outcome(severity, "Konten mit scheinbar neuem Kennwort.", affected)
    }
}

pub struct ForeignServers;

static GPO_022: CheckMeta = CheckMeta {
    id: "GPO-022",
    title: "Skripte oder Dateien von Servern außerhalb der Gesamtstruktur",
    category: Category::GroupPolicy,
    rationale: "Wer diesen Server kontrolliert, führt Code auf den Computern oder bei den Benutzern \
                dieser Domäne aus.",
    recommendation: "Skripte und Dateien nach SYSVOL oder auf einen Server der Gesamtstruktur verlegen.",
    references: &[REF],
};

impl Check for ForeignServers {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_022
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(sysvol) = &ctx.snap.sysvol else {
            return Outcome::NotApplicable("SYSVOL nicht geprüft.".into());
        };
        // shortcut: forest = DNS suffix of the forest root and this domain; short names are
        // taken as internal. Separate domain trees would need the full domain list.
        let own = [&ctx.snap.domain.dns_name, &ctx.snap.forest.root_domain_dns];
        let foreign = |host: &str| {
            // A private address is some internal server, not another organisation.
            if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                return !(ip.is_private() || ip.is_loopback() || ip.is_link_local());
            }
            host.contains('.')
                && !own.iter().any(|d| {
                    let d = d.to_ascii_lowercase();
                    host == d || host.ends_with(&format!(".{d}"))
                })
        };
        let users = ctx.snap.misc.logon_script_servers.iter().flatten();
        let affected: Vec<_> = sysvol
            .unc_servers
            .iter()
            .map(|(gpo, host)| (super::gpo_pol::label(ctx, gpo), host))
            .chain(users.map(|(dn, host)| (dn.clone(), host)))
            .filter(|(_, host)| foreign(host))
            .map(|(name, host)| AffectedObject::new(name, String::new(), host.clone()))
            .collect();
        if !affected.is_empty() {
            return outcome(Severity::High, "Verweise auf fremde Server.", affected);
        }
        if ctx.snap.misc.logon_script_servers.is_none() {
            return Outcome::NotApplicable("scriptPath der Benutzer nicht erfasst.".into());
        }
        super::gpo::pass_unless_incomplete(ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::*;
    use crate::config::Thresholds;
    use crate::model::{Group, Snapshot};

    fn run(c: &dyn Check, s: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        c.run(&Context::new(s, &t))
    }

    #[test]
    fn dns_admins_and_spns() {
        let mut s = base();
        assert!(matches!(run(&DnsAdmins, &s), Outcome::NotApplicable(_)));
        let mut bob = user("bob", 2001);
        bob.spns = vec!["HTTP/web".into()];
        let mut eve = user("eve", 2002);
        eve.spns = vec!["http/WEB".into()];
        s.groups.push(Group {
            when_created: None,
            sam: "DnsAdmins".into(),
            dn: format!("CN=DnsAdmins,{DOMAIN_DN}"),
            sid: dom_sid().with_rid(1101),
            group_type: 0,
            admin_count: false,
            members: vec![],
            security_descriptor: None,
        });
        assert_eq!(run(&DnsAdmins, &s), Outcome::Pass);
        assert_eq!(run(&DuplicateSpns, &s), Outcome::Pass);
        let at = s.groups.len() - 1;
        s.groups[at].members = vec![bob.dn.clone()];
        s.accounts.extend([bob, eve]);
        assert!(matches!(run(&DnsAdmins, &s), Outcome::Finding { .. }));
        assert!(matches!(run(&DuplicateSpns, &s), Outcome::Finding { .. }));
    }

    #[test]
    fn foreign_servers_and_faked_changes() {
        let mut s = base();
        assert!(matches!(run(&FakedPasswordChange, &s), Outcome::NotApplicable(_)));
        let admin = s.accounts[idx(&s, "Administrator")].dn.clone();
        s.misc.faked_pwd_changes = Some(vec![admin]);
        assert!(matches!(run(&FakedPasswordChange, &s), Outcome::Finding { severity: Severity::Medium, .. }));

        let internal = format!("fs01.{}", s.domain.dns_name);
        s.misc.logon_script_servers = Some(vec![("CN=a".into(), internal)]);
        s.sysvol = Some(crate::model::Sysvol { unc_servers: vec![("{A}".into(), "fs01".into()), ("{A}".into(), "192.168.1.5".into())], ..Default::default() });
        assert_eq!(run(&ForeignServers, &s), Outcome::Pass);
        s.sysvol.as_mut().unwrap().unc_servers.push(("{A}".into(), "files.other.tld".into()));
        assert!(matches!(run(&ForeignServers, &s), Outcome::Finding { .. }));
    }
}
