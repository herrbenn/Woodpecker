//! RODC password replication policy (DOM-015..DOM-018). Data: `Snapshot.rodcs`
//! (msDS-RevealOnDemandGroup, msDS-NeverRevealGroup, msDS-RevealedUsers, msDS-KrbTgtLink).

use std::collections::{BTreeMap, BTreeSet};

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::Rodc;

const REF_RODC_PRP: &str =
    "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/deploy/rodc/rodc-password-replication-policy";
const MAX_LISTED: usize = 50;

/// Accounts covered by a list of DNs: account directly, group recursively
/// (incl. primaryGroupID).
/// shortcut: FSP entries (S-1-5-11 Authenticated Users, S-1-1-0 Everyone) and groups of other
/// domains are not expanded (underestimate), upgrade by resolving ctx foreign principals.
fn expand(ctx: &Context<'_>, dns: &[String]) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for dn in dns {
        if let Some(a) = ctx.account_index_by_dn(dn) {
            out.insert(a);
        } else if let Some(g) = ctx.group_index_by_dn(dn) {
            out.extend(ctx.members_recursive(g).accounts);
        }
    }
    out
}

/// Tier 0 = privileged groups or SDProp-protected. RODC computer accounts are
/// excluded: they are meant to be on the RODC.
fn is_tier0(ctx: &Context<'_>, i: usize) -> bool {
    !ctx.snap.accounts[i].is_rodc() && (ctx.is_privileged(i) || ctx.is_sdprop_protected_account(i))
}

fn rodcs<'a>(ctx: &Context<'a>) -> Result<&'a [Rodc], Outcome> {
    match ctx.snap.rodcs.as_deref() {
        None => Err(Outcome::NotApplicable("RODC-Kennwortreplikation nicht gelesen.".into())),
        Some([]) => Err(Outcome::NotApplicable(
            "Keine schreibgeschützten Domänencontroller (RODC) vorhanden.".into(),
        )),
        Some(r) => Ok(r),
    }
}

fn account_object(ctx: &Context<'_>, i: usize, names: &[&str]) -> AffectedObject {
    let mut detail = format!("RODC {}", names.join(", "));
    let groups = ctx.privileged_groups_of(i);
    if !groups.is_empty() {
        detail.push_str(&format!("; Mitglied von {}", groups.join(", ")));
    }
    AffectedObject::account(&ctx.snap.accounts[i], detail)
}

fn finish_by_account(
    ctx: &Context<'_>,
    hits: BTreeMap<usize, Vec<&str>>,
    severity: Severity,
    what: &str,
) -> Outcome {
    if hits.is_empty() {
        return Outcome::Pass;
    }
    let total = hits.len();
    let cut = if total > MAX_LISTED { format!(" (Liste auf {MAX_LISTED} gekürzt)") } else { String::new() };
    Outcome::Finding {
        severity,
        summary: format!("{total} privilegierte Konten {what}{cut}."),
        affected: hits.iter().take(MAX_LISTED).map(|(&i, n)| account_object(ctx, i, n)).collect(),
    }
}

// ---------------------------------------------------------------- DOM-015

pub struct RodcRevealTier0;

static DOM_015: CheckMeta = CheckMeta {
    id: "DOM-015",
    title: "RODC darf Kennwörter privilegierter Konten zwischenspeichern",
    category: Category::DomainConfiguration,
    rationale: "Die Erlaubnisliste der Kennwortreplikationsrichtlinie (msDS-RevealOnDemandGroup) \
                bestimmt, welche Kennwörter auf einem RODC landen dürfen. Deckt sie privilegierte \
                Konten ab, liegen deren Secrets auf einem oft physisch ungeschützten \
                Standort-Server. Wer den RODC kompromittiert, erbt die Credentials.",
    recommendation: "Erlaubnisliste auf konkrete Konten des Standorts beschränken und privilegierte \
                     Konten und Gruppen entfernen. Verweigerungsliste prüfen (DOM-017). Bereits \
                     zwischengespeicherte Konten laut DOM-016 zurücksetzen.",
    references: &[REF_RODC_PRP],
};

impl Check for RodcRevealTier0 {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_015
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let rodcs = match rodcs(ctx) {
            Ok(r) => r,
            Err(o) => return o,
        };
        let mut hits: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
        for r in rodcs {
            let denied = expand(ctx, &r.never_reveal);
            for a in expand(ctx, &r.reveal_on_demand).difference(&denied) {
                if is_tier0(ctx, *a) {
                    hits.entry(*a).or_default().push(&r.sam);
                }
            }
        }
        finish_by_account(ctx, hits, Severity::Critical, "dürfen auf einem RODC zwischengespeichert werden")
    }
}

// ---------------------------------------------------------------- DOM-016

pub struct RodcRevealedTier0;

static DOM_016: CheckMeta = CheckMeta {
    id: "DOM-016",
    title: "Kennwörter privilegierter Konten liegen bereits auf einem RODC",
    category: Category::DomainConfiguration,
    rationale: "msDS-RevealedUsers listet Konten, deren Secrets bereits auf den RODC repliziert \
                wurden. Ein späteres Entfernen aus der Erlaubnisliste ändert daran nichts. \
                Privilegierte Konten in dieser Liste gelten als kompromittiert, sobald der RODC \
                kompromittiert ist.",
    recommendation: "Kennwörter der betroffenen Konten zweimal zurücksetzen. Danach die \
                     Replikationsrichtlinie korrigieren (DOM-015) und die Liste prüfen \
                     (Get-ADDomainControllerPasswordReplicationPolicyUsage).",
    references: &[REF_RODC_PRP],
};

impl Check for RodcRevealedTier0 {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_016
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let rodcs = match rodcs(ctx) {
            Ok(r) => r,
            Err(o) => return o,
        };
        let mut hits: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
        for r in rodcs {
            for dn in &r.revealed {
                // The RODC itself and its krbtgt_N are always revealed (part of provisioning).
                let own = dn.eq_ignore_ascii_case(&r.dn)
                    || r.krbtgt_dn.as_deref().is_some_and(|k| dn.eq_ignore_ascii_case(k));
                if own {
                    continue;
                }
                if let Some(a) = ctx.account_index_by_dn(dn).filter(|&a| is_tier0(ctx, a)) {
                    hits.entry(a).or_default().push(&r.sam);
                }
            }
        }
        finish_by_account(ctx, hits, Severity::Critical, "haben ihr Kennwort bereits auf einem RODC")
    }
}

// ---------------------------------------------------------------- DOM-017

pub struct RodcNeverRevealCoverage;

static DOM_017: CheckMeta = CheckMeta {
    id: "DOM-017",
    title: "RODC-Verweigerungsliste deckt privilegierte Konten nicht ab",
    category: Category::DomainConfiguration,
    rationale: "Die Verweigerungsliste (msDS-NeverRevealGroup) hat Vorrang vor der Erlaubnisliste \
                und schützt als Defense in Depth: Wird später z. B. Domain Users in die \
                Erlaubnisliste aufgenommen, bleiben Administratoren trotzdem ausgenommen. Ist sie \
                leer oder fehlen privilegierte Konten, genügt ein einziger Fehler in der \
                Erlaubnisliste.",
    recommendation: "Standard-Verweigerungsliste wiederherstellen (Denied RODC Password Replication \
                     Group, Administrators, Server/Account/Backup Operators) und alle privilegierten \
                     Gruppen (u. a. DnsAdmins, Print Operators, Key Admins) ergänzen.",
    references: &[REF_RODC_PRP],
};

impl Check for RodcNeverRevealCoverage {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_017
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let rodcs = match rodcs(ctx) {
            Ok(r) => r,
            Err(o) => return o,
        };
        let mut affected = Vec::new();
        let mut empty = 0usize;
        let mut latent: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
        for r in rodcs {
            if r.never_reveal.is_empty() {
                empty += 1;
                affected.push(AffectedObject::new(
                    r.sam.clone(),
                    r.dn.clone(),
                    "msDS-NeverRevealGroup leer oder nicht lesbar (Standard: Denied RODC Password \
                     Replication Group, Administrators, Server/Account/Backup Operators)",
                ));
                continue;
            }
            let denied = expand(ctx, &r.never_reveal);
            let allowed = expand(ctx, &r.reveal_on_demand);
            let tier0 = ctx.accounts().map(|(i, _)| i).filter(|&i| is_tier0(ctx, i));
            for i in tier0.filter(|i| !denied.contains(i) && !allowed.contains(i)) {
                latent.entry(i).or_default().push(&r.sam);
            }
        }
        if affected.is_empty() && latent.is_empty() {
            return Outcome::Pass;
        }
        let severity = if empty > 0 { Severity::Medium } else { Severity::Low };
        let latent_total = latent.len();
        affected.extend(latent.iter().take(MAX_LISTED).map(|(&i, n)| {
            let mut o = account_object(ctx, i, n);
            o.detail.push_str(" (nicht in der Verweigerungsliste)");
            o
        }));
        let cut = if latent_total > MAX_LISTED { format!(" (Liste auf {MAX_LISTED} gekürzt)") } else { String::new() };
        Outcome::Finding {
            severity,
            summary: format!(
                "{empty} RODC mit leerer Verweigerungsliste, {latent_total} privilegierte Konten \
                 nicht in der Verweigerungsliste{cut}. Mitglieder von DnsAdmins, Print Operators, \
                 Replicator und Key Admins sind im Standard nicht eingetragen und erscheinen hier \
                 als niedriger Hinweis."
            ),
            affected,
        }
    }
}

// ---------------------------------------------------------------- DOM-018

pub struct RodcKrbtgtAccount;

static DOM_018: CheckMeta = CheckMeta {
    id: "DOM-018",
    title: "krbtgt-Konto eines RODC privilegiert oder aktiviert",
    category: Category::DomainConfiguration,
    rationale: "Jeder RODC hat ein eigenes Konto krbtgt_<Nummer>, dessen Schlüssel die RODC-TGTs \
                signiert. Es ist standardmäßig deaktiviert und nicht privilegiert. Sitzt es in \
                einer privilegierten Gruppe, werden aus RODC-Tickets erweiterte Rechte.",
    recommendation: "krbtgt_<Nummer> aus allen privilegierten Gruppen entfernen und deaktiviert \
                     lassen. Danach das Kennwort des Kontos zurücksetzen.",
    references: &[REF_RODC_PRP],
};

impl Check for RodcKrbtgtAccount {
    fn meta(&self) -> &'static CheckMeta {
        &DOM_018
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let rodcs = match rodcs(ctx) {
            Ok(r) => r,
            Err(o) => return o,
        };
        let mut severity = Severity::Info;
        let mut affected = Vec::new();
        for r in rodcs {
            let Some(k) = r.krbtgt_dn.as_deref().and_then(|d| ctx.account_index_by_dn(d)) else {
                continue;
            };
            let a = &ctx.snap.accounts[k];
            if ctx.is_privileged(k) || ctx.is_sdprop_protected_account(k) {
                severity = severity.min(Severity::High);
                affected.push(AffectedObject::account(a, format!("RODC {}: in privilegierter Gruppe", r.sam)));
            } else if a.is_enabled() {
                severity = severity.min(Severity::Medium);
                affected.push(AffectedObject::account(
                    a,
                    format!("RODC {}: aktiviert (Standard: deaktiviert)", r.sam),
                ));
            }
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} krbtgt-Konten von RODCs sind privilegiert oder aktiviert.", affected.len()),
            affected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::flags::uac;
    use crate::model::sid::well_known as wk;
    use crate::model::{Account, Snapshot};

    fn run(c: &dyn Check, s: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        c.run(&Context::new(s, &t))
    }

    fn rodc_acct(name: &str, rid: u32) -> Account {
        Account {
            uac: uac::PARTIAL_SECRETS_ACCOUNT,
            primary_group_rid: Some(wk::RID_READONLY_DOMAIN_CONTROLLERS),
            ..computer(name, rid)
        }
    }

    fn admin_dn(snap: &Snapshot) -> String {
        snap.accounts[idx(snap, "Administrator")].dn.clone()
    }

    fn group_dn(snap: &Snapshot, sam: &str) -> String {
        snap.groups.iter().find(|g| g.sam == sam).unwrap().dn.clone()
    }

    /// base() + RODC01 with the given lists; adds RODC01 account.
    fn with_rodc(allowed: &[&str], denied: &[&str], revealed: &[&str]) -> Snapshot {
        let mut snap = base();
        let acct = rodc_acct("RODC01", 1105);
        let own = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        snap.rodcs = Some(vec![Rodc {
            dn: acct.dn.clone(),
            sam: "RODC01$".into(),
            reveal_on_demand: own(allowed),
            never_reveal: own(denied),
            revealed: own(revealed),
            krbtgt_dn: None,
        }]);
        snap.accounts.push(acct);
        snap
    }

    fn sev(o: &Outcome) -> Severity {
        match o {
            Outcome::Finding { severity, .. } => *severity,
            other => panic!("kein Befund: {other:?}"),
        }
    }

    fn affected(o: &Outcome) -> &[AffectedObject] {
        match o {
            Outcome::Finding { affected, .. } => affected,
            other => panic!("kein Befund: {other:?}"),
        }
    }

    #[test]
    fn not_applicable_without_rodcs() {
        let mut snap = base();
        let all: [&dyn Check; 4] = [&RodcRevealTier0, &RodcRevealedTier0, &RodcNeverRevealCoverage, &RodcKrbtgtAccount];
        for c in all {
            assert!(matches!(run(c, &snap), Outcome::NotApplicable(_)));
        }
        snap.rodcs = Some(vec![]);
        for c in all {
            assert!(matches!(run(c, &snap), Outcome::NotApplicable(m) if m.contains("Keine")));
        }
    }

    #[test]
    fn dom015_allowed_group_with_admin_is_critical() {
        let mut snap = with_rodc(&[], &[], &[]);
        let adn = admin_dn(&snap);
        let g = group("Allowed RODC Password Replication Group", dom_sid().with_rid(571), &[&adn]);
        snap.rodcs.as_mut().unwrap()[0].reveal_on_demand = vec![g.dn.clone()];
        snap.groups.push(g);
        let o = run(&RodcRevealTier0, &snap);
        assert_eq!(sev(&o), Severity::Critical);
        assert_eq!(affected(&o)[0].name, "Administrator");
        assert!(affected(&o)[0].detail.contains("RODC01$"));
    }

    #[test]
    fn dom015_deny_wins_and_nested() {
        let mut snap = with_rodc(&[], &[], &[]);
        let adn = admin_dn(&snap);
        let da = group_dn(&snap, "Domain Admins");
        let denied = group("Denied RODC Password Replication Group", dom_sid().with_rid(572), &[&da]);
        let helpdesk = group("helpdesk", dom_sid().with_rid(1200), &[&adn]);
        let allowed = group("Allowed RODC Password Replication Group", dom_sid().with_rid(571), &[&helpdesk.dn]);
        let (ddn, adn_g) = (denied.dn.clone(), allowed.dn.clone());
        snap.groups.extend([denied, helpdesk, allowed]);
        snap.rodcs.as_mut().unwrap()[0].reveal_on_demand = vec![adn_g.clone()];
        // Nested group reaches the admin: critical.
        assert_eq!(sev(&run(&RodcRevealTier0, &snap)), Severity::Critical);
        // Deny list (via nested Domain Admins) wins.
        snap.rodcs.as_mut().unwrap()[0].never_reveal = vec![ddn];
        assert_eq!(run(&RodcRevealTier0, &snap), Outcome::Pass);
        // Allowed non-admin only.
        let alice = user("alice", 1101);
        snap.rodcs.as_mut().unwrap()[0].never_reveal.clear();
        snap.rodcs.as_mut().unwrap()[0].reveal_on_demand = vec![alice.dn.clone()];
        snap.accounts.push(alice);
        assert_eq!(run(&RodcRevealTier0, &snap), Outcome::Pass);
    }

    #[test]
    fn dom015_domain_users_primary_group() {
        let snap0 = with_rodc(&[], &[], &[]);
        let du = group_dn(&snap0, "Domain Users");
        let snap = with_rodc(&[&du], &[], &[]);
        assert_eq!(sev(&run(&RodcRevealTier0, &snap)), Severity::Critical);
    }

    #[test]
    fn dom016_revealed_admin_is_critical_but_self_and_krbtgt_ignored() {
        let snap0 = with_rodc(&[], &[], &[]);
        let adn = admin_dn(&snap0);
        let snap = with_rodc(&[], &[], &[&adn]);
        assert_eq!(sev(&run(&RodcRevealedTier0, &snap)), Severity::Critical);
        let snap = with_rodc(&[], &[], &[&adn.to_uppercase()]);
        assert_eq!(sev(&run(&RodcRevealedTier0, &snap)), Severity::Critical);

        let k = user("krbtgt_12345", 1800);
        let alice = user("alice", 1101);
        let own = snap0.rodcs.as_ref().unwrap()[0].dn.clone();
        let mut snap = with_rodc(&[], &[], &[&own, &k.dn, &alice.dn]);
        snap.rodcs.as_mut().unwrap()[0].krbtgt_dn = Some(k.dn.clone());
        snap.accounts.extend([k, alice]);
        assert_eq!(run(&RodcRevealedTier0, &snap), Outcome::Pass);
    }

    #[test]
    fn dom017_empty_never_reveal_and_latent_tier0() {
        let snap = with_rodc(&[], &[], &[]);
        let o = run(&RodcNeverRevealCoverage, &snap);
        assert_eq!(sev(&o), Severity::Medium);
        assert!(affected(&o)[0].detail.contains("leer oder nicht lesbar"));

        // Deny list without admins: administrator is latent.
        let mut snap = with_rodc(&[], &[], &[]);
        let g = group("Denied RODC Password Replication Group", dom_sid().with_rid(572), &[]);
        snap.rodcs.as_mut().unwrap()[0].never_reveal = vec![g.dn.clone()];
        snap.groups.push(g);
        let o = run(&RodcNeverRevealCoverage, &snap);
        assert_eq!(sev(&o), Severity::Low);
        assert!(affected(&o).iter().any(|a| a.name == "Administrator"));
        assert!(!affected(&o).iter().any(|a| a.name == "RODC01$"));

        // Admin covered via Domain Admins in the deny list.
        let da = group_dn(&snap, "Domain Admins");
        let admins = group_dn(&snap, "Administrators");
        let snap2 = with_rodc(&[], &[&da, &admins], &[]);
        let o = run(&RodcNeverRevealCoverage, &snap2);
        // krbtgt is SDProp-protected but not covered: still latent. Administrator is covered.
        assert!(!affected(&o).iter().any(|a| a.name == "Administrator"));

        // Administrator allowed (DOM-015 territory) and not denied: not reported here.
        let snap3 = with_rodc(&[&admin_dn(&snap)], &[&group_dn(&snap, "Denied RODC Password Replication Group")], &[]);
        let o = run(&RodcNeverRevealCoverage, &snap3);
        assert!(!affected(&o).iter().any(|a| a.name == "Administrator"));
    }

    #[test]
    fn dom018_krbtgt_n_account() {
        let mut k = user("krbtgt_12345", 1800);
        k.uac |= uac::ACCOUNTDISABLE;
        let mut snap = with_rodc(&[], &[], &[]);
        snap.rodcs.as_mut().unwrap()[0].krbtgt_dn = Some(k.dn.clone());
        snap.accounts.push(k.clone());
        assert_eq!(run(&RodcKrbtgtAccount, &snap), Outcome::Pass);

        let i = idx(&snap, "krbtgt_12345");
        snap.accounts[i].uac = uac::NORMAL_ACCOUNT;
        assert_eq!(sev(&run(&RodcKrbtgtAccount, &snap)), Severity::Medium);

        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&k.dn]);
        assert_eq!(sev(&run(&RodcKrbtgtAccount, &snap)), Severity::High);

        snap.rodcs.as_mut().unwrap()[0].krbtgt_dn = None;
        assert_eq!(run(&RodcKrbtgtAccount, &snap), Outcome::Pass);
    }

    #[test]
    fn rodc_account_itself_not_tier0() {
        let snap0 = with_rodc(&[], &[], &[]);
        let own = snap0.rodcs.as_ref().unwrap()[0].dn.clone();
        let snap = with_rodc(&[&own], &[], &[]);
        assert_eq!(run(&RodcRevealTier0, &snap), Outcome::Pass);
    }
}
