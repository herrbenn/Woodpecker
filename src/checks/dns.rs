//! DNS zones (AD-integrated): dynamic update setting and zone ACLs.

use super::acl::{Target, TargetObj, rights_outcome};
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::sd::{SecurityDescriptor, rights as r};
use crate::model::sid::well_known as wk;
use crate::model::{DnsZone, DnsZones};

const REF_DNS_UPDATE: &str = "https://learn.microsoft.com/de-de/windows-server/networking/dns/deploy/secure-dns-dynamic-updates";
const REF_ADIDNS: &str = "https://learn.microsoft.com/de-de/openspecs/windows_protocols/ms-dnsp/445c7843-e4a1-4222-8c0f-630c230a4c80";

const NO_ZONES: &str = "DNS-Zonen nicht erfasst (Partition nicht lesbar oder älterer Snapshot).";

fn zones<'a>(ctx: &Context<'a>) -> Result<&'a DnsZones, Outcome> {
    ctx.snap.dns_zones.as_ref().ok_or_else(|| Outcome::NotApplicable(NO_ZONES.into()))
}

/// Real zones only; the pseudo zones RootDNSServers and "..*" (cache/trust anchors) carry no records to attack.
fn is_real(z: &DnsZone) -> bool {
    !z.name.starts_with("..") && !z.name.eq_ignore_ascii_case("RootDNSServers")
}

/// The domain's own zone, the forest root zone and the _msdcs zone.
fn is_core(ctx: &Context<'_>, z: &DnsZone) -> bool {
    let n = z.name.trim_end_matches('.').to_ascii_lowercase();
    let root = ctx.snap.forest.root_domain_dns.to_ascii_lowercase();
    n == ctx.snap.domain.dns_name.to_ascii_lowercase() || n == root || n == format!("_msdcs.{root}")
}

fn insecure_outcome(ctx: &Context<'_>, core: bool, severity: Severity) -> Outcome {
    let zs = match zones(ctx) {
        Ok(z) => z,
        Err(o) => return o,
    };
    let affected: Vec<_> = zs
        .zones
        .iter()
        .filter(|z| is_real(z) && is_core(ctx, z) == core && z.allow_update == Some(1))
        .map(|z| AffectedObject::new(z.name.clone(), z.dn.clone(), "Dynamische Updates: nicht sicher und sicher (nicht authentifizierte Updates erlaubt)"))
        .collect();
    if affected.is_empty() {
        let mut checked = zs.zones.iter().filter(|z| is_real(z) && is_core(ctx, z) == core).peekable();
        if (core && checked.peek().is_none()) || checked.any(|z| z.allow_update.is_none()) || zs.unreadable_partitions > 0 {
            return Outcome::NotApplicable("Einstellung für dynamische Updates nicht vollständig lesbar.".into());
        }
        return Outcome::Pass;
    }
    Outcome::Finding {
        severity,
        summary: format!("{} DNS-Zonen erlauben nicht sichere dynamische Updates.", affected.len()),
        affected,
    }
}

// ---------------------------------------------------------------- DOM-024

pub struct InsecureUpdateCoreZones;

static DOM_024: CheckMeta = CheckMeta {
    id: "DOM-024",
    title: "Nicht sichere dynamische DNS-Updates auf Domänen- oder _msdcs-Zone",
    category: Category::DomainConfiguration,
    rationale: "Erlaubt die Zone des AD-Namens oder _msdcs „nicht sichere und sichere“ Updates, kann \
                jeder Host im Netz ohne Anmeldung DNS-Einträge anlegen oder überschreiben, etwa \
                für DCs oder Dienste. Das ermöglicht Umleitung und Man-in-the-Middle.",
    recommendation: "Dynamische Updates der Zone auf „Nur sichere“ stellen (Zoneneigenschaften, \
                     Allgemein). Nicht-Windows-Clients über DHCP-Namensregistrierung mit \
                     Referenzkonto bedienen.",
    references: &[REF_DNS_UPDATE],
};

impl Check for InsecureUpdateCoreZones {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_024
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        insecure_outcome(ctx, true, Severity::High)
    }
}

// ---------------------------------------------------------------- DOM-025

pub struct InsecureUpdateOtherZones;

static DOM_025: CheckMeta = CheckMeta {
    id: "DOM-025",
    title: "Nicht sichere dynamische DNS-Updates auf weiteren Zonen",
    category: Category::DomainConfiguration,
    rationale: "Weitere AD-integrierte Zonen mit „nicht sichere und sichere“ Updates lassen \
                unauthentifizierte Einträge zu. Das Risiko ist geringer als bei der Domänenzone, \
                aber Namen dieser Zonen werden oft intern aufgelöst.",
    recommendation: "Dynamische Updates auf „Nur sichere“ stellen oder abschalten, sofern nicht \
                     zwingend nötig.",
    references: &[REF_DNS_UPDATE],
};

impl Check for InsecureUpdateOtherZones {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_025
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        insecure_outcome(ctx, false, Severity::Medium)
    }
}

// ---------------------------------------------------------------- DOM-026

pub struct ZoneCreateChild;

static DOM_026: CheckMeta = CheckMeta {
    id: "DOM-026",
    title: "Authenticated Users dürfen Einträge in DNS-Zonen anlegen",
    category: Category::DomainConfiguration,
    rationale: "Das Recht „Alle untergeordneten Objekte erstellen“ für Authenticated Users auf einer \
                Zone (Standard bei sicheren Updates) erlaubt jedem Domänenbenutzer, neue Namen \
                anzulegen, z. B. einen Wildcard-Eintrag oder einen noch nicht vorhandenen \
                Namen für NTLM-Relay und Umleitungen (ADIDNS-Angriffe). Die Zone der Domäne selbst \
                ist ausgenommen, weil Clients dort ihre Einträge selbst anlegen.",
    recommendation: "Recht auf den Zonen entfernen, wenn Clients nicht selbst Einträge anlegen \
                     müssen; sonst Wildcard-Eintrag selbst anlegen und \
                     Updates auf Domänencomputer beschränken.",
    references: &[REF_ADIDNS],
};

impl Check for ZoneCreateChild {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_026
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let zs = match zones(ctx) {
            Ok(z) => z,
            Err(o) => return o,
        };
        let (au, ev) = (wk::authenticated_users(), wk::everyone());
        let (mut read, mut affected) = (0, Vec::new());
        for z in zs.zones.iter().filter(|z| is_real(z)) {
            let Some(Ok(sd)) = z.security_descriptor.as_ref().map(|b| SecurityDescriptor::parse(&b.0)) else {
                continue;
            };
            read += 1;
            // Domain members register themselves here and need the right.
            if z.name.eq_ignore_ascii_case(&ctx.snap.domain.dns_name) {
                continue;
            }
            let who: std::collections::BTreeSet<&str> = sd
                .allow_aces()
                .filter(|a| a.mask & (r::CREATE_CHILD | r::GENERIC_ALL) != 0 || a.mask & r::FULL_CONTROL == r::FULL_CONTROL)
                .filter_map(|a| a.sid.as_ref())
                .filter_map(|s| (*s == au).then_some("Authenticated Users").or_else(|| (*s == ev).then_some("Everyone")))
                .collect();
            if !who.is_empty() {
                let who = who.into_iter().collect::<Vec<_>>().join(", ");
                affected.push(AffectedObject::new(z.name.clone(), z.dn.clone(), format!("{who}: Untergeordnete Objekte erstellen")));
            }
        }
        if read == 0 {
            return Outcome::NotApplicable("Security Descriptors der DNS-Zonen nicht erfasst oder nicht auswertbar.".into());
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: format!("Authenticated Users/Everyone dürfen auf {} DNS-Zonen Einträge anlegen.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- PRIV-012

pub struct ZoneRights;

static PRIV_012: CheckMeta = CheckMeta {
    id: "PRIV-012",
    title: "Gefährliche Berechtigungen nicht privilegierter Principals auf DNS-Zonen",
    category: Category::PrivilegedAccounts,
    rationale: "Wer in einer AD-integrierten DNS-Zone schreiben, Einträge anlegen oder löschen oder \
                die Zonen-ACL ändern darf, kann Namen von DCs und Diensten umbiegen und so \
                Anmeldedaten abgreifen oder Verkehr umleiten.",
    recommendation: "Schreibrechte auf Zonen nur Domain Admins, DnsAdmins, Domain Controllern und \
                     SYSTEM geben. Fremde Einträge entfernen; delegierte DNS-Verwalter als Tier 0 \
                     behandeln.",
    references: &[REF_ADIDNS],
};

impl Check for ZoneRights {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_012
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let zs = match zones(ctx) {
            Ok(z) => z,
            Err(o) => return o,
        };
        let targets: Vec<TargetObj<'_>> = zs
            .zones
            .iter()
            .filter(|z| is_real(z))
            .map(|z| TargetObj {
                name: format!("DNS-Zone {}", z.name),
                dn: z.dn.clone(),
                sid: None,
                kind: Target::DnsZone,
                sd: z.security_descriptor.as_ref(),
            })
            .collect();
        rights_outcome(ctx, &targets, Severity::High)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::*;
    use crate::config::Thresholds;
    use crate::model::Bytes;
    use crate::model::sd::build;

    fn zone(name: &str, update: Option<u8>, sd: Option<Vec<u8>>) -> DnsZone {
        DnsZone {
            name: name.into(),
            dn: format!("DC={name},CN=MicrosoftDNS,DC=DomainDnsZones,{DOMAIN_DN}"),
            allow_update: update,
            security_descriptor: sd.map(Bytes),
        }
    }

    fn snap_with(zs: Vec<DnsZone>) -> crate::model::Snapshot {
        let mut s = base();
        s.dns_zones = Some(DnsZones { zones: zs, unreadable_partitions: 0 });
        s
    }

    #[test]
    fn insecure_update() {
        let t = Thresholds::default();
        let mut s = base();
        assert!(matches!(InsecureUpdateCoreZones.run(&Context::new(&s, &t)), Outcome::NotApplicable(_)));
        s = snap_with(vec![
            zone("corp.example", Some(1), None),
            zone("_msdcs.corp.example", Some(2), None),
            zone("other.example", Some(1), None),
            zone("..TrustAnchors", Some(1), None),
        ]);
        let Outcome::Finding { severity, affected, .. } = InsecureUpdateCoreZones.run(&Context::new(&s, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!((severity, affected.len(), affected[0].name.as_str()), (Severity::High, 1, "corp.example"));
        let Outcome::Finding { severity, affected, .. } = InsecureUpdateOtherZones.run(&Context::new(&s, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!((severity, affected.len()), (Severity::Medium, 1));
        s.dns_zones.as_mut().unwrap().zones.retain(|z| z.allow_update != Some(1));
        assert_eq!(InsecureUpdateCoreZones.run(&Context::new(&s, &t)), Outcome::Pass);
        assert_eq!(InsecureUpdateOtherZones.run(&Context::new(&s, &t)), Outcome::Pass);
    }

    #[test]
    fn create_child_and_rights() {
        let t = Thresholds::default();
        let da = dom_sid().with_rid(wk::RID_DOMAIN_ADMINS);
        let helpdesk = dom_sid().with_rid(5000);
        let au_cc = build::sd(&da, &[build::allow(&wk::authenticated_users(), r::CREATE_CHILD)]);
        let clean = build::sd(&da, &[build::allow(&wk::authenticated_users(), r::READ_PROP), build::allow(&da, r::FULL_CONTROL)]);
        let mut s = snap_with(vec![zone("Corp.example", Some(2), Some(au_cc.clone()))]);
        assert_eq!(ZoneCreateChild.run(&Context::new(&s, &t)), Outcome::Pass); // own domain zone
        s = snap_with(vec![
            zone("corp.example", Some(2), Some(au_cc.clone())),
            zone("_msdcs.corp.example", Some(2), Some(au_cc.clone())),
            zone("other.example", Some(2), Some(au_cc)),
        ]);
        s.accounts.push(user("helpdesk", 5000));
        let Outcome::Finding { affected, .. } = ZoneCreateChild.run(&Context::new(&s, &t)) else {
            panic!("Fund erwartet")
        };
        let names: Vec<_> = affected.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["_msdcs.corp.example", "other.example"]);
        assert!(affected[0].detail.contains("Authenticated Users"));
        // AU CreateChild is DOM-026 only.
        assert_eq!(ZoneRights.run(&Context::new(&s, &t)), Outcome::Pass);

        s = snap_with(vec![zone("corp.example", Some(2), Some(clean))]);
        assert_eq!(ZoneCreateChild.run(&Context::new(&s, &t)), Outcome::Pass);

        let bad = build::sd(&da, &[build::allow(&helpdesk, r::CREATE_CHILD | r::WRITE_DAC)]);
        s = snap_with(vec![zone("corp.example", Some(2), Some(bad))]);
        s.accounts.push(user("helpdesk", 5000));
        let Outcome::Finding { severity, affected, .. } = ZoneRights.run(&Context::new(&s, &t)) else {
            panic!("Fund erwartet")
        };
        assert_eq!(severity, Severity::High);
        assert!(affected[0].detail.contains("CreateChild") && affected[0].detail.contains("WriteDacl"));

        s = snap_with(vec![zone("corp.example", Some(2), None)]);
        assert!(matches!(ZoneCreateChild.run(&Context::new(&s, &t)), Outcome::NotApplicable(_)));
        assert!(matches!(ZoneRights.run(&Context::new(&s, &t)), Outcome::NotApplicable(_)));
    }
}
