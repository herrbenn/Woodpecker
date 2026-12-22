//! PRIV-017/018, ACL-008..010, GPO-027/028: admin logon restriction, service
//! and synced admin accounts, who can read LAPS/gMSA passwords, link GPOs or
//! change files in SYSVOL.

use std::collections::{BTreeMap, BTreeSet};

use super::acl::{Principals, guids};
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::Sid;
use crate::model::sd::{Ace, Guid, SecurityDescriptor, ace_flags, rights as r};
use crate::model::sid::well_known as wk;
use crate::model::AccountKind;

const COMPUTER_CLASS: Guid =
    Guid::from_fields(0xbf967a86, 0x0de6, 0x11d0, [0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49, 0xe2]);

const OLD_SNAPSHOT: &str = "Daten nicht erfasst (älterer Snapshot oder nicht lesbar, siehe Hinweise).";

/// Everyone, Authenticated Users, Users, Domain Users, Domain Computers, Anonymous.
fn is_broad(ctx: &Context<'_>, sid: &Sid) -> bool {
    let d = &ctx.snap.domain.sid;
    [
        wk::everyone(),
        wk::authenticated_users(),
        Sid::new(5, &[7]),
        wk::builtin(545),
        d.with_rid(wk::RID_DOMAIN_USERS),
        d.with_rid(wk::RID_DOMAIN_COMPUTERS),
    ]
    .contains(sid)
}

fn finding(severity: Severity, summary: String, affected: Vec<AffectedObject>) -> Outcome {
    if affected.is_empty() {
        return Outcome::Pass;
    }
    Outcome::Finding { severity, summary: format!("{} {summary}", affected.len()), affected }
}

/// Collects (principal → objects) for every allow ACE that `hit` accepts and
/// whose trustee is not privileged. Returns (severity, one row per principal).
fn grants<'a>(
    ctx: &Context<'_>,
    objects: impl Iterator<Item = (&'a str, &'a [u8])>,
    broad: Severity,
    other: Severity,
    hit: impl Fn(&str, &Ace) -> bool,
) -> (Severity, Vec<AffectedObject>) {
    let p = Principals::new(ctx);
    let mut by_sid: BTreeMap<Sid, BTreeSet<&str>> = BTreeMap::new();
    for (name, raw) in objects {
        let Ok(sd) = SecurityDescriptor::parse(raw) else { continue };
        for ace in sd.allow_aces() {
            let Some(sid) = &ace.sid else { continue };
            if p.is_tier0(sid) || !hit(name, ace) {
                continue;
            }
            by_sid.entry(sid.clone()).or_default().insert(name);
        }
    }
    let mut severity = other;
    let rows = by_sid
        .into_iter()
        .map(|(sid, on)| {
            if is_broad(ctx, &sid) {
                severity = broad;
            }
            let shown = on.iter().take(20).copied().collect::<Vec<_>>().join(", ");
            let more = if on.len() > 20 { format!(" und {} weitere", on.len() - 20) } else { String::new() };
            AffectedObject::new(p.name(&sid), sid.to_string(), format!("auf {}: {shown}{more}", on.len()))
        })
        .collect();
    (severity, rows)
}

pub struct AdminLogonRestriction;

static GPO_027: CheckMeta = CheckMeta {
    id: "GPO-027",
    title: "Domänen-Admins dürfen sich an Arbeitsplätzen und Servern anmelden",
    category: Category::GroupPolicy,
    rationale: "Meldet sich ein Domänen-Admin an einem normalen Rechner an, lassen sich dort seine \
                Zugangsdaten abgreifen und die ganze Domäne übernehmen.",
    recommendation: "Per GPO auf den Computer-OUs (nicht auf den DCs) „Lokal anmelden verweigern“ und \
                     „Anmelden über Remotedesktopdienste verweigern“ für Domänen-Admins setzen.",
    references: &["https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/appendix-f--securing-domain-admins-groups-in-active-directory"],
};

impl Check for AdminLogonRestriction {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_027
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let (Some(s), Some(gp), Some(ou_links)) = (&ctx.snap.sysvol, &ctx.snap.group_policy, &ctx.snap.misc.ou_links)
        else {
            return Outcome::NotApplicable(OLD_SNAPSHOT.into());
        };
        let da = ctx.snap.domain.sid.with_rid(wk::RID_DOMAIN_ADMINS).to_string();
        // Links on the DC OU do not restrict workstations or member servers.
        let linked = |gpo: &str| {
            gp.domain_links.iter().chain(ou_links).any(|g| g.eq_ignore_ascii_case(gpo))
        };
        let denies = |right: &str| {
            s.privilege_rights.iter().any(|p| {
                p.right == right
                    && linked(&p.gpo)
                    && p.principals.iter().any(|x| *x == da || x.to_ascii_lowercase().ends_with("domain admins") || x.to_ascii_lowercase().ends_with("domänen-admins"))
            })
        };
        let missing: Vec<AffectedObject> = [
            ("SeDenyInteractiveLogonRight", "Lokal anmelden verweigern"),
            ("SeDenyRemoteInteractiveLogonRight", "Anmelden über Remotedesktopdienste verweigern"),
        ]
        .iter()
        .filter(|(right, _)| !denies(right))
        .map(|(right, label)| AffectedObject::new(*label, "", format!("keine verknüpfte GPO setzt {right} für Domänen-Admins")))
        .collect();
        if missing.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity: Severity::Medium,
            summary: "Keine Anmeldesperre für Domänen-Admins per Gruppenrichtlinie.".into(),
            affected: missing,
        }
    }
}

pub struct SysvolFileRights;

static GPO_028: CheckMeta = CheckMeta {
    id: "GPO-028",
    title: "Skripte und Programme in SYSVOL durch normale Benutzer änderbar",
    category: Category::GroupPolicy,
    rationale: "Diese Dateien laufen bei der Anmeldung oder beim Start auf vielen Rechnern. Wer sie ändern \
                kann, führt dort eigenen Code aus, auch mit den Rechten von Administratoren.",
    recommendation: "Schreibrechte auf SYSVOL und NETLOGON auf Administratoren beschränken.",
    references: &["https://attack.mitre.org/techniques/T1037/001/"],
};

impl Check for SysvolFileRights {
    fn meta(&self) -> &'static CheckMeta {
        &GPO_028
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(acls) = &ctx.snap.misc.sysvol_acls else {
            return Outcome::NotApplicable(OLD_SNAPSHOT.into());
        };
        // FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_WRITE, GENERIC_ALL, WRITE_DAC, WRITE_OWNER
        const WRITE: u32 = 0x2 | 0x4 | 0x4000_0000 | 0x1000_0000 | r::WRITE_DAC | r::WRITE_OWNER;
        let (severity, rows) = grants(
            ctx,
            acls.iter().map(|(n, b)| (n.as_str(), b.0.as_slice())),
            Severity::Critical,
            Severity::High,
            |_, ace| ace.mask & WRITE != 0 && ace.flags & ace_flags::INHERIT_ONLY == 0,
        );
        finding(severity, "nicht privilegierte Principals können SYSVOL-Dateien ändern.".into(), rows)
    }
}

pub struct ServiceAdmins;

static PRIV_017: CheckMeta = CheckMeta {
    id: "PRIV-017",
    title: "Dienstkonten mit Administratorrechten ohne SPN",
    category: Category::PrivilegedAccounts,
    rationale: "Kennwörter von Dienstkonten liegen auf Servern und in Programmen und werden selten \
                gewechselt. Mit Administratorrechten führt ein kompromittierter Dienst zur ganzen Domäne.",
    recommendation: "Dienstkonten aus privilegierten Gruppen entfernen und nur die nötigen Rechte geben; \
                     wo möglich gMSA verwenden. (Erkennung über den Namen, bitte prüfen.)",
    references: &["https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models"],
};

fn looks_like_service(sam: &str) -> bool {
    let s = sam.to_ascii_lowercase();
    ["sa_", "sa-", "srv"].iter().any(|p| s.starts_with(p))
        || ["svc", "service", "dienst", "backup", "veeam", "scan", "sql", "monitor", "sync"].iter().any(|k| s.contains(k))
}

impl Check for ServiceAdmins {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_017
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let rows = ctx
            .privileged_accounts()
            // Accounts with an SPN are reported by KRB-001.
            .filter(|(_, a)| a.kind == AccountKind::User && a.is_enabled() && a.spns.is_empty() && looks_like_service(&a.sam))
            .map(|(_, a)| AffectedObject::account(a, a.description.clone().unwrap_or_else(|| "Name deutet auf Dienstkonto".into())))
            .collect();
        finding(Severity::Medium, "privilegierte Konten sehen nach Dienstkonten aus.".into(), rows)
    }
}

pub struct SyncedAdmins;

static PRIV_018: CheckMeta = CheckMeta {
    id: "PRIV-018",
    title: "Privilegierte Konten werden mit Entra ID synchronisiert (hybride Konten)",
    category: Category::PrivilegedAccounts,
    rationale: "Ein hybrides Admin-Konto verbindet beide Welten: Wer die Cloud-Anmeldung übernimmt, hat das \
                lokale Konto und umgekehrt.",
    recommendation: "Privilegierte Konten von der Synchronisierung ausschließen; in Entra eigene \
                     Nur-Cloud-Adminkonten verwenden. (Erkennung über ms-DS-ConsistencyGuid, bitte prüfen.)",
    references: &["https://learn.microsoft.com/de-de/entra/identity/role-based-access-control/best-practices"],
};

impl Check for SyncedAdmins {
    fn meta(&self) -> &'static CheckMeta {
        &PRIV_018
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(synced) = &ctx.snap.misc.synced_sids else {
            return Outcome::NotApplicable(OLD_SNAPSHOT.into());
        };
        let rows = ctx
            .privileged_accounts()
            .filter(|(_, a)| a.kind == AccountKind::User && a.is_enabled() && synced.contains(&a.sid))
            .map(|(_, a)| AffectedObject::account(a, "ms-DS-ConsistencyGuid gesetzt"))
            .collect();
        finding(Severity::High, "privilegierte Konten werden offenbar nach Entra ID synchronisiert.".into(), rows)
    }
}

pub struct LapsReaders;

static ACL_008: CheckMeta = CheckMeta {
    id: "ACL-008",
    title: "Wer darf LAPS-Kennwörter lesen",
    category: Category::Acl,
    rationale: "Ein LAPS-Kennwort ist das lokale Administratorkennwort eines Rechners. Jede zusätzliche \
                Lesedelegation vergrößert den Kreis, der diese Rechner übernehmen kann.",
    recommendation: "Delegationen auf den OUs prüfen und das Leserecht auf wenige Admin-Gruppen beschränken.",
    references: &["https://learn.microsoft.com/de-de/windows-server/identity/laps/laps-concepts-overview"],
};

impl Check for LapsReaders {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_008
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let (Some(attrs), Some(ous)) = (&ctx.snap.misc.laps_guids, &ctx.snap.org_units) else {
            return Outcome::NotApplicable(OLD_SNAPSHOT.into());
        };
        if attrs.is_empty() {
            return Outcome::NotApplicable("Kein LAPS-Kennwortattribut im Schema (DOM-006).".into());
        }
        let attrs: Vec<Guid> = attrs.iter().filter_map(|b| <[u8; 16]>::try_from(b.0.as_slice()).ok()).map(Guid).collect();
        let domain = ctx.snap.domain.security_descriptor.as_ref().map(|b| (ctx.snap.domain.dn.as_str(), b.0.as_slice()));
        let objects = ous
            .ous
            .iter()
            .filter_map(|o| o.security_descriptor.as_ref().map(|b| (o.dn.as_str(), b.0.as_slice())));
        let (severity, rows) = grants(ctx, domain.into_iter().chain(objects), Severity::High, Severity::Low, |_, ace| {
            // Only delegations set here; inherited ones are reported at their origin.
            !ace.is_inherited()
                && ace.mask & r::CONTROL_ACCESS != 0
                && ace.sid.as_ref() != Some(&wk::principal_self())
                && match ace.object_type {
                    Some(g) => attrs.contains(&g),
                    None => ace.inherited_object_type.is_none_or(|c| c == COMPUTER_CLASS),
                }
        });
        finding(severity, "nicht privilegierte Principals dürfen LAPS-Kennwörter lesen.".into(), rows)
    }
}

pub struct BroadGmsaReaders;

static ACL_009: CheckMeta = CheckMeta {
    id: "ACL-009",
    title: "gMSA-Kennwort für breite Gruppen abrufbar",
    category: Category::Acl,
    rationale: "Wer das Kennwort eines gMSA abrufen darf, kann sich als dieser Dienst anmelden.",
    recommendation: "PrincipalsAllowedToRetrieveManagedPassword auf die Server beschränken, die den Dienst ausführen.",
    references: &["https://attack.mitre.org/techniques/T1555/"],
};

impl Check for BroadGmsaReaders {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_009
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let objects = ctx
            .snap
            .accounts
            .iter()
            .filter_map(|a| a.gmsa_readers.as_ref().map(|b| (a.sam.as_str(), b.0.as_slice())));
        let mut objects = objects.peekable();
        if objects.peek().is_none() {
            return Outcome::NotApplicable("Kein gMSA mit Abrufberechtigung erfasst.".into());
        }
        let (_, rows) = grants(ctx, objects, Severity::High, Severity::High, |_, ace| {
            ace.sid.as_ref().is_some_and(|s| is_broad(ctx, s))
        });
        finding(Severity::High, "breite Gruppen können gMSA-Kennwörter abrufen.".into(), rows)
    }
}

pub struct GpoLinkRights;

static ACL_010: CheckMeta = CheckMeta {
    id: "ACL-010",
    title: "Wer darf weitere GPOs ändern und GPOs an OUs oder Standorten verknüpfen",
    category: Category::Acl,
    rationale: "Wer eine GPO ändern oder verknüpfen kann, führt Code auf allen Rechnern und Benutzern \
                darunter aus. An Standorten trifft das auch Domain Controller.",
    recommendation: "Delegationen prüfen; Ändern und Verknüpfen nur für wenige Admin-Gruppen erlauben. \
                     GPOs der Domäne und der DCs meldet GPO-002.",
    references: &["https://attack.mitre.org/techniques/T1484/001/"],
};

impl Check for GpoLinkRights {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_010
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let (Some(gp), Some(ous), Some(sites)) = (&ctx.snap.group_policy, &ctx.snap.org_units, &ctx.snap.misc.site_sds)
        else {
            return Outcome::NotApplicable(OLD_SNAPSHOT.into());
        };
        let core = |guid: &str| gp.domain_links.iter().chain(&gp.dc_ou_links).any(|g| g.eq_ignore_ascii_case(guid));
        let gpos: Vec<(String, &[u8])> = gp
            .gpos
            .iter()
            .filter(|g| !core(&g.guid))
            .filter_map(|g| {
                let name = format!("GPO {}", g.name.as_deref().unwrap_or(&g.guid));
                Some((name, g.security_descriptor.as_ref()?.0.as_slice()))
            })
            .collect();
        let targets = ous
            .ous
            .iter()
            .filter_map(|o| o.security_descriptor.as_ref().map(|b| (o.dn.as_str(), b.0.as_slice())))
            .chain(sites.iter().map(|(dn, b)| (dn.as_str(), b.0.as_slice())));
        let all = gpos.iter().map(|(n, b)| (n.as_str(), *b)).chain(targets);
        let (severity, rows) = grants(ctx, all, Severity::High, Severity::Low, |name, ace| {
            if ace.is_inherited() || ace.flags & ace_flags::INHERIT_ONLY != 0 {
                return false;
            }
            let take_over = ace.mask & (r::WRITE_DAC | r::WRITE_OWNER) != 0;
            let write = ace.mask & (r::WRITE_PROP | r::GENERIC_WRITE | r::GENERIC_ALL) != 0;
            let attr = name.starts_with("GPO ") || ace.object_type.is_none_or(|g| g == guids::GP_LINK);
            take_over || (write && attr)
        });
        finding(severity, "nicht privilegierte Principals können GPOs ändern oder verknüpfen.".into(), rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::{DOMAIN_DN, base, dom_sid, set_group_members, user};
    use crate::config::Thresholds;
    use crate::model::Bytes;
    use crate::model::sd::build;
    use crate::model::{GroupPolicy, PrivilegeRight, Sysvol};

    #[test]
    fn writable_sysvol_script_and_missing_logon_block() {
        let mut snap = base();
        let t = Thresholds::default();
        let sd = build::sd(&dom_sid().with_rid(512), &[build::allow(&wk::authenticated_users(), 0x2)]);
        snap.misc.sysvol_acls = Some(vec![(r"scripts\logon.bat".into(), Bytes(sd))]);
        snap.sysvol = Some(Sysvol::default());
        snap.group_policy = Some(GroupPolicy::default());
        snap.misc.ou_links = Some(vec!["{A}".into()]);
        let ctx = Context::new(&snap, &t);
        assert!(matches!(SysvolFileRights.run(&ctx), Outcome::Finding { severity: Severity::Critical, .. }));
        assert!(matches!(AdminLogonRestriction.run(&ctx), Outcome::Finding { .. }));

        let da = dom_sid().with_rid(wk::RID_DOMAIN_ADMINS).to_string();
        let deny = |right: &str| PrivilegeRight { gpo: "{A}".into(), right: right.into(), principals: vec![da.clone()] };
        snap.sysvol = Some(Sysvol {
            privilege_rights: vec![deny("SeDenyInteractiveLogonRight"), deny("SeDenyRemoteInteractiveLogonRight")],
            ..Default::default()
        });
        assert_eq!(AdminLogonRestriction.run(&Context::new(&snap, &t)), Outcome::Pass);
    }

    #[test]
    fn service_and_synced_admins() {
        let mut snap = base();
        let t = Thresholds::default();
        let svc = user("svc_backup", 1200);
        let dn = svc.dn.clone();
        snap.misc.synced_sids = Some(vec![svc.sid.clone()]);
        snap.accounts.push(svc);
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&dn]);
        let ctx = Context::new(&snap, &t);
        assert!(matches!(ServiceAdmins.run(&ctx), Outcome::Finding { .. }));
        assert!(matches!(SyncedAdmins.run(&ctx), Outcome::Finding { .. }));
        assert!(dn.ends_with(DOMAIN_DN));
    }
}
