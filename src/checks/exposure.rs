//! PRIV-015 (BadSuccessor, dMSA), DOM-035 (DC addresses without subnet).

use std::net::IpAddr;

use super::acl::Principals;
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::sd::{Guid, SecurityDescriptor, rights as r};

/// First build of Windows Server 2025, the first DC version that knows dMSAs.
const BUILD_2025: u32 = 26100;

pub struct BadSuccessor;

static PRIV_015: CheckMeta = CheckMeta {
    id: "PRIV-015",
    title: "OUs erlauben nicht privilegierten Principals das Anlegen von dMSAs (BadSuccessor)",
    category: Category::PrivilegedAccounts,
    rationale: "Ab Windows Server 2025 kann ein delegiertes Dienstkonto (dMSA) als Nachfolger eines \
                beliebigen Kontos eingetragen werden. Wer in einer OU dMSAs anlegen oder deren ACL \
                ändern darf, kann so Rechte bis zum Domain Admin erlangen.",
    recommendation: "Alle DCs mit dem Update vom August 2025 (CVE-2025-53779) oder neuer versorgen und \
                     Rechte zum Anlegen von Objekten in OUs auf Tier 0 beschränken.",
    references: &["https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory"],
};

impl Check for BadSuccessor {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_015
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let has_2025 = ctx.accounts().any(|(_, a)| {
            a.is_domain_controller()
                && a.operating_system_version.as_deref().and_then(build).is_some_and(|b| b >= BUILD_2025)
        });
        if !has_2025 {
            return Outcome::NotApplicable("Kein Domain Controller mit Windows Server 2025.".into());
        }
        let Some(org) = &ctx.snap.org_units else {
            return Outcome::NotApplicable("Organisationseinheiten nicht erfasst.".into());
        };
        let guid = ctx.snap.misc.dmsa_class_guid.as_ref().and_then(|b| <[u8; 16]>::try_from(b.0.as_slice()).ok());
        let Some(dmsa) = guid.map(Guid) else {
            return Outcome::NotApplicable("dMSA-Schemaklasse nicht lesbar.".into());
        };

        let principals = Principals::new(ctx);
        let mut unreadable = 0;
        let mut affected = Vec::new();
        for ou in &org.ous {
            let Some(sd) = ou.security_descriptor.as_ref().and_then(|d| SecurityDescriptor::parse(&d.0).ok()) else {
                unreadable += 1;
                continue;
            };
            // shortcut: deny ACEs are not subtracted; upgrade if this produces false positives.
            let mut who: Vec<String> = sd
                .allow_aces()
                .filter(|ace| {
                    let m = ace.mask;
                    let any_type = ace.object_type.is_none();
                    let takeover = m & (r::GENERIC_ALL | r::WRITE_DAC | r::WRITE_OWNER) != 0;
                    let create = m & r::CREATE_CHILD != 0 && ace.object_type.is_none_or(|g| g == dmsa);
                    (takeover && any_type) || create
                })
                .filter_map(|ace| ace.sid.as_ref())
                .chain(sd.owner.as_ref())
                .filter(|sid| !principals.is_tier0(sid))
                .map(|sid| principals.name(sid))
                .collect();
            who.sort_unstable();
            who.dedup();
            if !who.is_empty() {
                let name = ou.dn.split(',').next().unwrap_or(&ou.dn).to_owned();
                affected.push(AffectedObject::new(name, ou.dn.clone(), who.join(", ")));
            }
        }
        if !affected.is_empty() {
            return Outcome::Finding {
                severity: Severity::High,
                summary: format!("{} OUs sind für BadSuccessor ausnutzbar.", affected.len()),
                affected,
            };
        }
        if unreadable > 0 {
            return Outcome::NotApplicable(format!("Berechtigungen von {unreadable} OUs nicht lesbar."));
        }
        Outcome::Pass
    }
}

/// "10.0 (26100)" -> 26100
fn build(version: &str) -> Option<u32> {
    version.split_once('(')?.1.trim_end_matches(')').parse().ok()
}

pub struct DcWithoutSubnet;

static DOM_035: CheckMeta = CheckMeta {
    id: "DOM-035",
    title: "Domain-Controller-Adressen ohne passendes Subnetz",
    category: Category::DomainConfiguration,
    rationale: "Ohne Subnetzobjekt ordnen Clients sich keinem Standort zu und melden sich an \
                beliebigen DCs an; das erschwert auch die Auswertung von Anmeldeereignissen.",
    recommendation: "In „Active Directory-Standorte und -Dienste“ die Subnetze anlegen und dem \
                     richtigen Standort zuordnen.",
    references: &["https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/creating-a-site-design"],
};

impl Check for DcWithoutSubnet {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_035
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let misc = &ctx.snap.misc;
        let (Some(subnets), Some(dcs)) = (&misc.subnets, &misc.dc_addresses) else {
            return Outcome::NotApplicable("Subnetze oder DC-Adressen nicht erfasst.".into());
        };
        let subnets: Vec<(IpAddr, u32)> = subnets.iter().filter_map(|s| cidr(s)).collect();
        // Many sites never define IPv6 subnets; only judge IPv6 if at least one exists.
        let any_v6 = subnets.iter().any(|(n, _)| n.is_ipv6());
        let mut unresolved = 0;
        let mut affected = Vec::new();
        for (host, ips) in dcs {
            if ips.is_empty() {
                unresolved += 1;
            }
            for &ip in ips {
                let skip = match ip {
                    IpAddr::V4(a) => a.is_loopback() || a.is_link_local(),
                    IpAddr::V6(a) => !any_v6 || a.is_loopback() || a.segments()[0] & 0xffc0 == 0xfe80,
                };
                if !skip && !subnets.iter().any(|&(n, len)| contains(n, len, ip)) {
                    affected.push(AffectedObject::new(host.clone(), String::new(), ip.to_string()));
                }
            }
        }
        if !affected.is_empty() {
            return Outcome::Finding {
                severity: Severity::Low,
                summary: format!("{} DC-Adressen liegen in keinem Subnetz.", affected.len()),
                affected,
            };
        }
        if unresolved > 0 || dcs.is_empty() {
            return Outcome::NotApplicable("Nicht alle Domain Controller per DNS auflösbar.".into());
        }
        Outcome::Pass
    }
}

fn cidr(s: &str) -> Option<(IpAddr, u32)> {
    let (net, len) = s.split_once('/')?;
    Some((net.parse().ok()?, len.parse().ok()?))
}

fn contains(net: IpAddr, len: u32, ip: IpAddr) -> bool {
    // Both as 128-bit, so one shift works for IPv4 and IPv6.
    let (n, i, bits) = match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => (u128::from(u32::from(n)), u128::from(u32::from(i)), 32),
        (IpAddr::V6(n), IpAddr::V6(i)) => (u128::from(n), u128::from(i), 128),
        _ => return false,
    };
    len <= bits && (n ^ i).checked_shr(bits - len).unwrap_or(0) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::*;
    use crate::config::Thresholds;
    use crate::model::sd::build as fixture;
    use crate::model::{Bytes, OrgUnit, OrgUnits, Snapshot};

    fn run(c: &dyn Check, s: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        c.run(&Context::new(s, &t))
    }

    #[test]
    fn subnet_matching() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(contains(ip("10.1.0.0"), 16, ip("10.1.200.3")));
        assert!(!contains(ip("10.1.0.0"), 16, ip("10.2.0.1")));
        assert!(contains(ip("0.0.0.0"), 0, ip("192.168.1.1")));
        assert!(contains(ip("2001:db8::"), 32, ip("2001:db8::5")));
        assert!(!contains(ip("10.0.0.0"), 8, ip("2001:db8::5")));

        let mut s = base();
        assert!(matches!(run(&DcWithoutSubnet, &s), Outcome::NotApplicable(_)));
        s.misc.subnets = Some(vec!["10.0.0.0/24".into()]);
        s.misc.dc_addresses = Some(vec![("dc01".into(), vec![ip("10.0.0.5"), ip("fe80::1")])]);
        assert_eq!(run(&DcWithoutSubnet, &s), Outcome::Pass);
        s.misc.dc_addresses = Some(vec![("dc01".into(), vec![ip("172.16.0.5")])]);
        assert!(matches!(run(&DcWithoutSubnet, &s), Outcome::Finding { .. }));
    }

    #[test]
    fn bad_successor() {
        let dmsa = [7u8; 16];
        let mut s = base();
        assert!(matches!(run(&BadSuccessor, &s), Outcome::NotApplicable(_)));
        let mut dc = computer("DC25", 3000);
        dc.uac = crate::model::flags::uac::SERVER_TRUST_ACCOUNT;
        dc.operating_system_version = Some("10.0 (26100)".into());
        s.accounts.push(dc);
        s.misc.dmsa_class_guid = Some(Bytes(dmsa.to_vec()));
        let ou = |aces: &[_]| OrgUnits {
            default_computers_dn: None,
            default_users_dn: None,
            ous: vec![OrgUnit {
                dn: format!("OU=A,{DOMAIN_DN}"),
                protected: None,
                security_descriptor: Some(Bytes(fixture::sd(&dom_sid().with_rid(512), aces))),
            }],
        };
        let helpdesk = dom_sid().with_rid(4000);
        s.org_units = Some(ou(&[fixture::allow_object(&helpdesk, r::CREATE_CHILD, Guid([1; 16]))]));
        assert_eq!(run(&BadSuccessor, &s), Outcome::Pass);
        s.org_units = Some(ou(&[fixture::allow_object(&helpdesk, r::CREATE_CHILD, Guid(dmsa))]));
        assert!(matches!(run(&BadSuccessor, &s), Outcome::Finding { .. }));
    }
}
