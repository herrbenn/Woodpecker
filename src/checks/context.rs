//! Precomputed indices for checks: lookups by DN/SID, recursive group
//! membership (incl. primaryGroupID), privileged and SDProp-protected principals.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::config::Thresholds;
use crate::model::flags::trust_attributes;
use crate::model::sid::well_known as wk;
use crate::model::time::days_between;
use crate::model::{Account, Group, Sid, Snapshot};

/// Groups treated as privileged (task list "Privilegierte Konten").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PrivGroup {
    DomainAdmins,
    EnterpriseAdmins,
    SchemaAdmins,
    Administrators,
    AccountOperators,
    ServerOperators,
    BackupOperators,
    PrintOperators,
    DnsAdmins,
    GroupPolicyCreatorOwners,
}

impl PrivGroup {
    pub const ALL: [PrivGroup; 10] = [
        PrivGroup::DomainAdmins,
        PrivGroup::EnterpriseAdmins,
        PrivGroup::SchemaAdmins,
        PrivGroup::Administrators,
        PrivGroup::AccountOperators,
        PrivGroup::ServerOperators,
        PrivGroup::BackupOperators,
        PrivGroup::PrintOperators,
        PrivGroup::DnsAdmins,
        PrivGroup::GroupPolicyCreatorOwners,
    ];

    pub fn default_name(self) -> &'static str {
        match self {
            PrivGroup::DomainAdmins => "Domain Admins",
            PrivGroup::EnterpriseAdmins => "Enterprise Admins",
            PrivGroup::SchemaAdmins => "Schema Admins",
            PrivGroup::Administrators => "Administrators",
            PrivGroup::AccountOperators => "Account Operators",
            PrivGroup::ServerOperators => "Server Operators",
            PrivGroup::BackupOperators => "Backup Operators",
            PrivGroup::PrintOperators => "Print Operators",
            PrivGroup::DnsAdmins => "DnsAdmins",
            PrivGroup::GroupPolicyCreatorOwners => "Group Policy Creator Owners",
        }
    }

    /// Exists only in the forest root domain.
    pub fn forest_root_only(self) -> bool {
        matches!(self, PrivGroup::EnterpriseAdmins | PrivGroup::SchemaAdmins)
    }

    fn locate(self) -> GroupRef {
        match self {
            PrivGroup::DomainAdmins => GroupRef::DomainRid(wk::RID_DOMAIN_ADMINS),
            PrivGroup::EnterpriseAdmins => GroupRef::RootRid(wk::RID_ENTERPRISE_ADMINS),
            PrivGroup::SchemaAdmins => GroupRef::RootRid(wk::RID_SCHEMA_ADMINS),
            PrivGroup::Administrators => GroupRef::Builtin(wk::BUILTIN_ADMINISTRATORS),
            PrivGroup::AccountOperators => GroupRef::Builtin(wk::BUILTIN_ACCOUNT_OPERATORS),
            PrivGroup::ServerOperators => GroupRef::Builtin(wk::BUILTIN_SERVER_OPERATORS),
            PrivGroup::BackupOperators => GroupRef::Builtin(wk::BUILTIN_BACKUP_OPERATORS),
            PrivGroup::PrintOperators => GroupRef::Builtin(wk::BUILTIN_PRINT_OPERATORS),
            // DnsAdmins has a non-well-known RID; the name is not localized.
            PrivGroup::DnsAdmins => GroupRef::Name("DnsAdmins"),
            PrivGroup::GroupPolicyCreatorOwners => {
                GroupRef::DomainRid(wk::RID_GROUP_POLICY_CREATOR_OWNERS)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum GroupRef {
    DomainRid(u32),
    /// RID relative to the forest root domain (resolvable only there).
    RootRid(u32),
    Builtin(u32),
    Name(&'static str),
}

const RID_BUILTIN_REPLICATOR: u32 = 552;

/// Groups protected by AdminSDHolder/SDProp (Server 2012+), see MS "Appendix C".
const SDPROP_GROUPS: &[GroupRef] = &[
    GroupRef::DomainRid(wk::RID_DOMAIN_ADMINS),
    GroupRef::DomainRid(wk::RID_DOMAIN_CONTROLLERS),
    GroupRef::DomainRid(wk::RID_READONLY_DOMAIN_CONTROLLERS),
    GroupRef::DomainRid(wk::RID_KEY_ADMINS),
    GroupRef::RootRid(wk::RID_SCHEMA_ADMINS),
    GroupRef::RootRid(wk::RID_ENTERPRISE_ADMINS),
    GroupRef::RootRid(wk::RID_ENTERPRISE_KEY_ADMINS),
    GroupRef::Builtin(wk::BUILTIN_ADMINISTRATORS),
    GroupRef::Builtin(wk::BUILTIN_ACCOUNT_OPERATORS),
    GroupRef::Builtin(wk::BUILTIN_SERVER_OPERATORS),
    GroupRef::Builtin(wk::BUILTIN_PRINT_OPERATORS),
    GroupRef::Builtin(wk::BUILTIN_BACKUP_OPERATORS),
    GroupRef::Builtin(RID_BUILTIN_REPLICATOR),
];

/// Result of a recursive membership expansion. Indices point into
/// `snapshot.accounts` / `snapshot.groups`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Membership {
    pub accounts: BTreeSet<usize>,
    /// Members from other domains / well-known SIDs (foreignSecurityPrincipal).
    pub foreign: BTreeSet<Sid>,
    /// Member DNs not found in the snapshot (e.g. other domain of the forest).
    pub unresolved: BTreeSet<String>,
    pub nested_groups: BTreeSet<usize>,
}

#[derive(Debug, Clone)]
pub struct PrivilegedGroup {
    pub kind: PrivGroup,
    /// Actual sAMAccountName if found, else the default English name.
    pub name: String,
    pub group: Option<usize>,
    pub members: Membership,
}

pub struct Context<'a> {
    pub snap: &'a Snapshot,
    pub thresholds: &'a Thresholds,
    account_by_dn: HashMap<String, usize>,
    group_by_dn: HashMap<String, usize>,
    group_by_sid: HashMap<Sid, usize>,
    fsp_by_dn: HashMap<String, usize>,
    primary_members: HashMap<u32, Vec<usize>>,
    privileged_groups: Vec<PrivilegedGroup>,
    /// account index → names of privileged groups it belongs to
    privileged: BTreeMap<usize, Vec<String>>,
    sdprop_accounts: BTreeSet<usize>,
    sdprop_groups: BTreeSet<usize>,
    protected_users: Option<BTreeSet<usize>>,
}

impl<'a> Context<'a> {
    pub fn new(snap: &'a Snapshot, thresholds: &'a Thresholds) -> Self {
        let lc = |s: &str| s.to_ascii_lowercase();
        let mut primary_members: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, a) in snap.accounts.iter().enumerate() {
            if let Some(rid) = a.primary_group_rid {
                primary_members.entry(rid).or_default().push(i);
            }
        }
        let mut ctx = Self {
            snap,
            thresholds,
            account_by_dn: snap.accounts.iter().enumerate().map(|(i, a)| (lc(&a.dn), i)).collect(),
            group_by_dn: snap.groups.iter().enumerate().map(|(i, g)| (lc(&g.dn), i)).collect(),
            group_by_sid: snap.groups.iter().enumerate().map(|(i, g)| (g.sid.clone(), i)).collect(),
            fsp_by_dn: snap
                .foreign_principals
                .iter()
                .enumerate()
                .map(|(i, f)| (lc(&f.dn), i))
                .collect(),
            primary_members,
            privileged_groups: Vec::new(),
            privileged: BTreeMap::new(),
            sdprop_accounts: BTreeSet::new(),
            sdprop_groups: BTreeSet::new(),
            protected_users: None,
        };

        let privileged_groups: Vec<PrivilegedGroup> = PrivGroup::ALL
            .iter()
            .map(|&kind| {
                let group = ctx.resolve(kind.locate());
                PrivilegedGroup {
                    kind,
                    name: group.map_or_else(
                        || kind.default_name().to_owned(),
                        |g| snap.groups[g].sam.clone(),
                    ),
                    group,
                    members: group.map(|g| ctx.members_recursive(g)).unwrap_or_default(),
                }
            })
            .collect();
        let mut privileged: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for pg in &privileged_groups {
            for &a in &pg.members.accounts {
                privileged.entry(a).or_default().push(pg.name.clone());
            }
        }

        let mut sdprop_accounts = BTreeSet::new();
        let mut sdprop_groups = BTreeSet::new();
        for r in SDPROP_GROUPS {
            if let Some(g) = ctx.resolve(*r) {
                let m = ctx.members_recursive(g);
                sdprop_accounts.extend(m.accounts);
                sdprop_groups.insert(g);
                sdprop_groups.extend(m.nested_groups);
            }
        }
        for (i, a) in snap.accounts.iter().enumerate() {
            if matches!(a.rid(), Some(wk::RID_ADMINISTRATOR | wk::RID_KRBTGT)) {
                sdprop_accounts.insert(i);
            }
        }

        let protected_users = ctx
            .resolve(GroupRef::DomainRid(wk::RID_PROTECTED_USERS))
            .map(|g| ctx.members_recursive(g).accounts);

        ctx.privileged_groups = privileged_groups;
        ctx.privileged = privileged;
        ctx.sdprop_accounts = sdprop_accounts;
        ctx.sdprop_groups = sdprop_groups;
        ctx.protected_users = protected_users;
        ctx
    }

    fn resolve(&self, r: GroupRef) -> Option<usize> {
        match r {
            GroupRef::DomainRid(rid) => self.group_index_by_sid(&self.snap.domain.sid.with_rid(rid)),
            GroupRef::RootRid(rid) => {
                let root_sid = if self.snap.is_forest_root() {
                    Some(&self.snap.domain.sid)
                } else {
                    self.snap.forest.root_domain_sid.as_ref()
                };
                root_sid.and_then(|s| self.group_index_by_sid(&s.with_rid(rid)))
            }
            GroupRef::Builtin(rid) => self.group_index_by_sid(&wk::builtin(rid)),
            GroupRef::Name(n) => self.snap.groups.iter().position(|g| g.sam.eq_ignore_ascii_case(n)),
        }
    }

    pub fn group_index_by_sid(&self, sid: &Sid) -> Option<usize> {
        self.group_by_sid.get(sid).copied()
    }

    pub fn group(&self, idx: usize) -> Option<&Group> {
        self.snap.groups.get(idx)
    }

    pub fn group_index_by_dn(&self, dn: &str) -> Option<usize> {
        self.group_by_dn.get(&dn.to_ascii_lowercase()).copied()
    }

    pub fn account_index_by_dn(&self, dn: &str) -> Option<usize> {
        self.account_by_dn.get(&dn.to_ascii_lowercase()).copied()
    }

    /// Transitive members of a group: `member` attribute, nested groups and
    /// accounts whose primaryGroupID points to a visited group.
    pub fn members_recursive(&self, group_idx: usize) -> Membership {
        let mut m = Membership::default();
        let mut visited = BTreeSet::new();
        let mut stack = vec![group_idx];
        while let Some(g) = stack.pop() {
            if !visited.insert(g) {
                continue;
            }
            let Some(grp) = self.snap.groups.get(g) else {
                continue;
            };
            if grp.sid.is_in_domain(&self.snap.domain.sid) {
                if let Some(v) = grp.sid.rid().and_then(|r| self.primary_members.get(&r)) {
                    m.accounts.extend(v.iter().copied());
                }
            }
            for dn in &grp.members {
                let key = dn.to_ascii_lowercase();
                if let Some(&a) = self.account_by_dn.get(&key) {
                    m.accounts.insert(a);
                } else if let Some(&sub) = self.group_by_dn.get(&key) {
                    stack.push(sub);
                } else if let Some(f) = self
                    .fsp_by_dn
                    .get(&key)
                    .and_then(|&f| self.snap.foreign_principals.get(f))
                {
                    m.foreign.insert(f.sid.clone());
                } else {
                    m.unresolved.insert(dn.clone());
                }
            }
        }
        visited.remove(&group_idx);
        m.nested_groups = visited;
        m
    }

    pub fn privileged_groups(&self) -> &[PrivilegedGroup] {
        &self.privileged_groups
    }

    pub fn is_privileged(&self, account_idx: usize) -> bool {
        self.privileged.contains_key(&account_idx)
    }

    /// Names of the privileged groups an account is (transitively) in.
    pub fn privileged_groups_of(&self, account_idx: usize) -> &[String] {
        self.privileged.get(&account_idx).map_or(&[], Vec::as_slice)
    }

    pub fn privileged_accounts(&self) -> impl Iterator<Item = (usize, &'a Account)> + '_ {
        self.privileged
            .keys()
            .filter_map(|&i| self.snap.accounts.get(i).map(|a| (i, a)))
    }

    pub fn accounts(&self) -> impl Iterator<Item = (usize, &'a Account)> {
        self.snap.accounts.iter().enumerate()
    }

    pub fn protected_users_exists(&self) -> bool {
        self.protected_users.is_some()
    }

    pub fn in_protected_users(&self, account_idx: usize) -> bool {
        self.protected_users
            .as_ref()
            .is_some_and(|s| s.contains(&account_idx))
    }

    pub fn is_sdprop_protected_account(&self, account_idx: usize) -> bool {
        self.sdprop_accounts.contains(&account_idx)
    }

    pub fn is_sdprop_protected_group(&self, group_idx: usize) -> bool {
        self.sdprop_groups.contains(&group_idx)
    }

    /// Domain SIDs known to be in this forest: own domain, the root (from the
    /// GC) and within-forest trust partners. Forest-root groups (Enterprise
    /// Admins …) are only accepted by RID under these, never from other forests.
    pub fn forest_domain_sids(&self) -> Vec<Sid> {
        let s = self.snap;
        let mut v = vec![s.domain.sid.clone()];
        v.extend(s.forest.root_domain_sid.clone());
        v.extend(
            s.trusts
                .iter()
                .filter(|t| t.attributes & trust_attributes::WITHIN_FOREST != 0)
                .filter_map(|t| t.sid.clone()),
        );
        v
    }

    /// Whole days between `ts` and the collection time.
    pub fn age_days(&self, ts: i64) -> i64 {
        days_between(ts, self.snap.collected_at)
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;

    #[test]
    fn group_index_by_dn_case_insensitive() {
        let snap = base();
        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        let dn = snap.groups[0].dn.to_uppercase();
        assert_eq!(ctx.group_index_by_dn(&dn), Some(0));
        assert_eq!(ctx.group_index_by_dn("CN=none"), None);
    }

    #[test]
    fn recursive_membership_with_nesting_primary_group_and_cycle() {
        let mut snap = base();
        let alice = user("alice", 1101);
        let mut bob = user("bob", 1102);
        bob.primary_group_rid = Some(1200); // primary group "Helpdesk"
        let carol = user("carol", 1103);
        snap.accounts.extend([alice.clone(), bob, carol.clone()]);
        let fsp = crate::model::ForeignPrincipal {
            dn: "CN=S-1-5-21-9-9-9-1000,CN=ForeignSecurityPrincipals,DC=corp,DC=example".into(),
            sid: "S-1-5-21-9-9-9-1000".parse().unwrap(),
        };
        snap.foreign_principals.push(fsp.clone());
        let helpdesk = group("Helpdesk", dom_sid().with_rid(1200), &[&carol.dn, &fsp.dn]);
        let tier0 = group(
            "Tier0",
            dom_sid().with_rid(1201),
            &[&helpdesk.dn, "CN=x,DC=other,DC=example"],
        );
        // Cycle: Helpdesk ⊂ Tier0 ⊂ Helpdesk
        let mut helpdesk = helpdesk;
        helpdesk.members.push(tier0.dn.clone());
        set_group_members(&mut snap, wk::RID_DOMAIN_ADMINS, &[&alice.dn, &tier0.dn]);
        snap.groups.extend([helpdesk, tier0]);

        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        let da = ctx
            .privileged_groups()
            .iter()
            .find(|p| p.kind == PrivGroup::DomainAdmins)
            .unwrap();
        let names: Vec<_> = da.members.accounts.iter().map(|&i| snap.accounts[i].sam.as_str()).collect();
        // Administrator is direct DA member in base(); bob via primaryGroupID.
        assert_eq!(names, vec!["Administrator", "alice", "bob", "carol"]);
        assert_eq!(da.members.foreign.len(), 1);
        assert_eq!(da.members.unresolved.len(), 1);
        assert_eq!(da.members.nested_groups.len(), 2);

        let bob_idx = snap.accounts.iter().position(|a| a.sam == "bob").unwrap();
        assert!(ctx.is_privileged(bob_idx));
        assert!(ctx.privileged_groups_of(bob_idx).contains(&"Domain Admins".to_owned()));
        assert!(ctx.is_sdprop_protected_account(bob_idx));
    }

    #[test]
    fn forest_root_groups_only_in_root() {
        let mut snap = base();
        snap.forest.root_domain_dn = "DC=root,DC=example".into();
        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        let ea = ctx
            .privileged_groups()
            .iter()
            .find(|p| p.kind == PrivGroup::EnterpriseAdmins)
            .unwrap();
        assert!(ea.group.is_none());
    }

    #[test]
    fn forest_root_groups_from_gc_in_child() {
        let mut snap = base();
        snap.forest.root_domain_dn = "DC=root,DC=example".into();
        let root_sid: Sid = "S-1-5-21-7-8-9".parse().unwrap();
        snap.forest.root_domain_sid = Some(root_sid.clone());
        let alice = user("alice", 1101);
        snap.accounts.push(alice.clone());
        snap.groups.push(group(
            "Enterprise Admins",
            root_sid.with_rid(wk::RID_ENTERPRISE_ADMINS),
            &[&alice.dn, "CN=Administrator,CN=Users,DC=root,DC=example"],
        ));
        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        let ea = ctx
            .privileged_groups()
            .iter()
            .find(|p| p.kind == PrivGroup::EnterpriseAdmins)
            .unwrap();
        assert!(ea.group.is_some());
        assert_eq!(ea.members.unresolved.len(), 1);
        let a = idx(&snap, "alice");
        assert!(ctx.is_privileged(a));
        assert!(ctx.is_sdprop_protected_account(a));
    }

    #[test]
    fn age_relative_to_collection() {
        let snap = base();
        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        assert_eq!(ctx.age_days(days_ago(30)), 30);
        assert!(ctx.protected_users_exists());
        assert!(!ctx.in_protected_users(0));
    }
}
