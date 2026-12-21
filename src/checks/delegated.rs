//! ACL-006/007 (delegations on OUs and the domain head), DOM-036 (service password
//! policy), HYG-020 (sIDHistory of unknown domains), HYG-021 (computers joined by users).

use super::acl::Principals;
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::Sid;
use crate::model::sid::well_known as wk;
use crate::model::sd::{Ace, Guid, SecurityDescriptor, ace_type, rights as r};

const REF: &str = "https://www.pingcastle.com/PingCastleFiles/ad_hc_rules_list.html";
/// User-Force-Change-Password
const RESET_PASSWORD: Guid = Guid::from_fields(0x0029_9570, 0x246d, 0x11d0, [0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29]);
const DANGEROUS_EXTENDED: &[(Guid, &str)] = &[
    (Guid::from_fields(0x45ec_5156, 0xdb7e, 0x47bb, [0xb5, 0x3f, 0xdb, 0xeb, 0x2d, 0x03, 0xc4, 0x0f]), "Reanimate-Tombstones"),
    (Guid::from_fields(0xccc2_dc7d, 0xa6ad, 0x4a7a, [0x88, 0x46, 0xc0, 0x4e, 0x3c, 0xc5, 0x35, 0x01]), "Unexpire-Password"),
    (Guid::from_fields(0xba33_815a, 0x4f93, 0x4c76, [0x87, 0xf3, 0x57, 0x57, 0x4b, 0xff, 0x81, 0x09]), "Migrate-SID-History"),
];

fn finding(severity: Severity, summary: &str, affected: Vec<AffectedObject>) -> Outcome {
    Outcome::Finding { severity, summary: format!("{} {summary}", affected.len()), affected }
}

fn allows(a: &Ace) -> bool {
    matches!(a.ace_type, ace_type::ACCESS_ALLOWED | ace_type::ACCESS_ALLOWED_OBJECT)
}

/// Everyone, Anonymous, Authenticated Users, BUILTIN\Users, Domain Users/Computers.
fn is_broad(domain: &Sid, sid: &Sid) -> bool {
    *sid == wk::everyone()
        || *sid == wk::authenticated_users()
        || *sid == Sid::new(5, &[7])
        || *sid == Sid::new(5, &[32, 545])
        || *sid == domain.with_rid(513)
        || *sid == domain.with_rid(515)
}

/// (name, descriptor) of all OUs, plus the number that could not be read.
fn ou_descriptors<'a>(ctx: &Context<'a>) -> Option<(Vec<(&'a str, SecurityDescriptor)>, usize)> {
    let org = ctx.snap.org_units.as_ref()?;
    let parsed: Vec<_> = org
        .ous
        .iter()
        .filter_map(|o| Some((o.dn.as_str(), SecurityDescriptor::parse(&o.security_descriptor.as_ref()?.0).ok()?)))
        .collect();
    let unreadable = org.ous.len() - parsed.len();
    Some((parsed, unreadable))
}

pub struct BroadOuRights;

static ACL_006: CheckMeta = CheckMeta {
    id: "ACL-006",
    title: "Breite Gruppen haben Änderungsrechte auf Organisationseinheiten",
    category: Category::Acl,
    rationale: "Jeder Domänenbenutzer könnte Objekte in der OU anlegen, ändern, löschen oder \
                Kennwörter zurücksetzen.",
    recommendation: "Die Delegierung entfernen und bei Bedarf eine eigene, kleine Gruppe berechtigen.",
    references: &[REF],
};

impl Check for BroadOuRights {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_006
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some((ous, unreadable)) = ou_descriptors(ctx) else {
            return Outcome::NotApplicable("Organisationseinheiten nicht erfasst.".into());
        };
        let principals = Principals::new(ctx);
        let write = r::GENERIC_ALL | r::GENERIC_WRITE | r::WRITE_DAC | r::WRITE_OWNER
            | r::CREATE_CHILD | r::DELETE_CHILD | r::DELETE_TREE | r::DELETE | r::WRITE_PROP;
        let mut affected = Vec::new();
        for (dn, sd) in &ous {
            let mut who: Vec<String> = sd
                .dacl
                .iter()
                .flatten()
                // Inherited ACEs are reported where they are set (parent OU or ACL-002).
                .filter(|a| allows(a) && !a.is_inherited())
                .filter(|a| {
                    // A right limited to one property is not counted.
                    let property_only = a.mask & write == r::WRITE_PROP && a.object_type.is_some();
                    let extended = a.mask & r::CONTROL_ACCESS != 0
                        && a.object_type.is_none_or(|g| g == RESET_PASSWORD);
                    (a.mask & write != 0 && !property_only) || extended
                })
                .filter_map(|a| a.sid.as_ref())
                .filter(|s| is_broad(&ctx.snap.domain.sid, s))
                .map(|s| principals.name(s))
                .collect();
            who.sort_unstable();
            who.dedup();
            if !who.is_empty() {
                affected.push(AffectedObject::new((*dn).to_owned(), (*dn).to_owned(), who.join(", ")));
            }
        }
        if !affected.is_empty() {
            return finding(Severity::High, "OUs mit Änderungsrechten für breite Gruppen.", affected);
        }
        if unreadable > 0 {
            return Outcome::NotApplicable(format!("Berechtigungen von {unreadable} OUs nicht lesbar."));
        }
        Outcome::Pass
    }
}

pub struct DangerousExtendedRights;

static ACL_007: CheckMeta = CheckMeta {
    id: "ACL-007",
    title: "Gefährliche erweiterte Rechte (Tombstone-Wiederherstellung, SID-History, Kennwortablauf)",
    category: Category::Acl,
    rationale: "Damit lassen sich gelöschte Konten wiederbeleben, SIDs in die sIDHistory schreiben \
                oder abgelaufene Kennwörter reaktivieren.",
    recommendation: "Die Berechtigung entfernen, sofern sie nicht für ein laufendes Projekt nötig ist.",
    references: &[REF],
};

impl Check for DangerousExtendedRights {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_007
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let head = ctx.snap.domain.security_descriptor.as_ref().and_then(|d| SecurityDescriptor::parse(&d.0).ok());
        let Some(head) = head else {
            return Outcome::NotApplicable("Security Descriptor des Domänenobjekts nicht erfasst.".into());
        };
        let (mut targets, unreadable) = ou_descriptors(ctx).unwrap_or_default();
        targets.push((ctx.snap.domain.dn.as_str(), head));
        let principals = Principals::new(ctx);
        let mut affected = Vec::new();
        for (dn, sd) in &targets {
            for a in sd.dacl.iter().flatten() {
                if !allows(a) || a.is_inherited() || a.mask & r::CONTROL_ACCESS == 0 {
                    continue;
                }
                let Some((_, right)) = DANGEROUS_EXTENDED.iter().find(|(g, _)| a.object_type == Some(*g)) else {
                    continue;
                };
                let Some(sid) = a.sid.as_ref() else { continue };
                // The default domain ACL grants Unexpire-Password to Authenticated Users.
                let default = *right == "Unexpire-Password" && *sid == wk::authenticated_users();
                if !default && !principals.is_tier0(sid) {
                    let detail = format!("{}: {right}", principals.name(sid));
                    affected.push(AffectedObject::new((*dn).to_owned(), (*dn).to_owned(), detail));
                }
            }
        }
        if !affected.is_empty() {
            return finding(Severity::Medium, "gefährliche erweiterte Rechte.", affected);
        }
        if unreadable > 0 {
            return Outcome::NotApplicable(format!("Berechtigungen von {unreadable} OUs nicht lesbar."));
        }
        Outcome::Pass
    }
}

pub struct NoServicePasswordPolicy;

static DOM_036: CheckMeta = CheckMeta {
    id: "DOM-036",
    title: "Keine Kennwortrichtlinie mit 20 Zeichen für Dienstkonten",
    category: Category::DomainConfiguration,
    rationale: "Kennwörter von Dienstkonten lassen sich per Kerberoasting offline angreifen; erst \
                lange Kennwörter machen das unpraktikabel.",
    recommendation: "Eine Fine-Grained Password Policy mit mindestens 20 Zeichen für Dienstkonten \
                     anlegen oder gMSAs verwenden. PSOs sind nur für Domain Admins lesbar.",
    references: &[REF],
};

impl Check for NoServicePasswordPolicy {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_036
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let long = std::iter::once(&ctx.snap.domain.password_policy)
            .chain(ctx.snap.fine_grained_policies.iter().map(|p| &p.policy))
            .any(|p| p.min_length.is_some_and(|l| l >= 20));
        if long {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Info,
            summary: "Keine sichtbare Kennwortrichtlinie verlangt 20 Zeichen.".into(),
            affected: Vec::new(),
        }
    }
}

pub struct UnknownSidHistory;

static HYG_020: CheckMeta = CheckMeta {
    id: "HYG-020",
    title: "sIDHistory aus unbekannten Domänen",
    category: Category::AccountHygiene,
    rationale: "SIDs aus Domänen ohne Vertrauensstellung stammen meist aus alten Migrationen und \
                werden nicht mehr gebraucht; sie verschleiern Berechtigungen.",
    recommendation: "Berechtigungen auf die neuen SIDs umstellen und sIDHistory leeren.",
    references: &[REF],
};

impl Check for UnknownSidHistory {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_020
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let mut known = ctx.forest_domain_sids();
        known.push(ctx.snap.domain.sid.clone());
        known.extend(ctx.snap.trusts.iter().filter_map(|t| t.sid.clone()));
        // Only domain SIDs (S-1-5-21-...); BUILTIN and well-known ones are HYG-007's job.
        let affected: Vec<_> = ctx
            .accounts()
            .filter_map(|(_, a)| {
                let unknown: Vec<String> = a
                    .sid_history
                    .iter()
                    .filter(|s| s.to_string().starts_with("S-1-5-21-"))
                    .filter(|s| !known.iter().any(|d| s.is_in_domain(d)))
                    .map(ToString::to_string)
                    .collect();
                (!unknown.is_empty()).then(|| AffectedObject::account(a, unknown.join(", ")))
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        finding(Severity::Low, "Konten mit sIDHistory aus unbekannten Domänen.", affected)
    }
}

pub struct ComputersJoinedByUsers;

static HYG_021: CheckMeta = CheckMeta {
    id: "HYG-021",
    title: "Computerkonten von nicht privilegierten Benutzern aufgenommen",
    category: Category::AccountHygiene,
    rationale: "Der Ersteller (mS-DS-CreatorSID) behält Rechte am Computerobjekt und kann damit je \
                nach Konfiguration Delegierung setzen oder das LAPS-Kennwort lesen.",
    recommendation: "Besitzer und Rechte dieser Objekte auf Tier-0- bzw. Join-Konten umstellen und \
                     ms-DS-MachineAccountQuota auf 0 setzen.",
    references: &[REF],
};

impl Check for ComputersJoinedByUsers {
    fn meta(&self) -> &'static CheckMeta {
        &HYG_021
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(joined) = &ctx.snap.misc.joined_computers else {
            return Outcome::NotApplicable("mS-DS-CreatorSID nicht erfasst.".into());
        };
        let principals = Principals::new(ctx);
        let affected: Vec<_> = joined
            .iter()
            .filter(|(_, creator)| !principals.is_tier0(creator))
            .map(|(dn, creator)| {
                let name = dn.split(',').next().unwrap_or(dn).to_owned();
                AffectedObject::new(name, dn.clone(), format!("aufgenommen von {}", principals.name(creator)))
            })
            .collect();
        if affected.is_empty() {
            return Outcome::Pass;
        }
        finding(Severity::Low, "Computer wurden von normalen Benutzern aufgenommen.", affected)
    }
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

    fn with_ou(aces: &[Ace]) -> Snapshot {
        let mut s = base();
        let admins = dom_sid().with_rid(512);
        s.domain.security_descriptor = Some(Bytes(fixture::sd(&admins, &[])));
        s.org_units = Some(OrgUnits {
            default_computers_dn: None,
            default_users_dn: None,
            ous: vec![OrgUnit {
                dn: format!("OU=A,{DOMAIN_DN}"),
                protected: None,
                security_descriptor: Some(Bytes(fixture::sd(&admins, aces))),
            }],
        });
        s
    }

    #[test]
    fn ou_delegations() {
        let au = wk::authenticated_users();
        let other = Guid([1; 16]);
        let s = with_ou(&[fixture::allow_object(&au, r::WRITE_PROP, other)]);
        assert_eq!(run(&BroadOuRights, &s), Outcome::Pass);
        assert_eq!(run(&DangerousExtendedRights, &s), Outcome::Pass);
        let s = with_ou(&[fixture::allow_object(&au, r::CONTROL_ACCESS, RESET_PASSWORD)]);
        assert!(matches!(run(&BroadOuRights, &s), Outcome::Finding { .. }));
        let helpdesk = dom_sid().with_rid(4000);
        let s = with_ou(&[fixture::allow_object(&helpdesk, r::CONTROL_ACCESS, DANGEROUS_EXTENDED[2].0)]);
        assert!(matches!(run(&DangerousExtendedRights, &s), Outcome::Finding { .. }));
    }

    #[test]
    fn sid_history_and_joins() {
        let mut s = base();
        assert!(matches!(run(&ComputersJoinedByUsers, &s), Outcome::NotApplicable(_)));
        s.misc.joined_computers = Some(vec![("CN=PC1".into(), dom_sid().with_rid(512))]);
        assert_eq!(run(&ComputersJoinedByUsers, &s), Outcome::Pass);
        s.misc.joined_computers = Some(vec![("CN=PC1".into(), dom_sid().with_rid(4000))]);
        assert!(matches!(run(&ComputersJoinedByUsers, &s), Outcome::Finding { .. }));

        assert_eq!(run(&UnknownSidHistory, &s), Outcome::Pass);
        let mut u = user("mig", 2001);
        u.sid_history = vec!["S-1-5-21-7-8-9-1234".parse().unwrap()];
        s.accounts.push(u);
        assert!(matches!(run(&UnknownSidHistory, &s), Outcome::Finding { .. }));
    }
}
