//! Category "Berechtigungen (ACL)": DCSync rights, dangerous rights on Tier-0
//! objects, owners of Tier-0 objects. Works on the owner + DACL collected with
//! the SD-Flags control; deny ACEs are not evaluated (see ARCHITECTURE.md).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::accounts::{inactive_detail, inactive_limit};
use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::sd::{Ace, Guid, SecurityDescriptor, rights as r};
use crate::model::sid::well_known as wk;
use crate::model::{Bytes, Sid};

const REF_DCSYNC: &str =
    "https://learn.microsoft.com/de-de/windows/win32/adschema/r-ds-replication-get-changes-all";
const REF_ADMINSDHOLDER: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory";
const REF_LEAST_PRIV: &str = "https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models";

/// schemaIDGUID / rightsGuid values; identical in every forest.
pub mod guids {
    use super::Guid;
    const fn g(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
        Guid::from_fields(d1, d2, d3, d4)
    }
    pub const GET_CHANGES: Guid =
        g(0x1131_f6aa, 0x9c07, 0x11d1, [0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2]);
    pub const GET_CHANGES_ALL: Guid =
        g(0x1131_f6ad, 0x9c07, 0x11d1, [0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2]);
    pub const FORCE_CHANGE_PASSWORD: Guid =
        g(0x0029_9570, 0x246d, 0x11d0, [0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29]);
    pub const MEMBER: Guid =
        g(0xbf96_79c0, 0x0de6, 0x11d0, [0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49, 0xe2]);
    pub const SPN: Guid =
        g(0xf3a6_4788, 0x5306, 0x11d1, [0xa9, 0xc5, 0x00, 0x00, 0xf8, 0x03, 0x67, 0xc1]);
    pub const KEY_CREDENTIAL_LINK: Guid =
        g(0x5b47_d60f, 0x6090, 0x40b2, [0x9f, 0x37, 0x2a, 0x4d, 0xe8, 0x8f, 0x30, 0x63]);
    pub const ALLOWED_TO_ACT: Guid =
        g(0x3f78_c3e5, 0xf79a, 0x46bd, [0xa0, 0xb8, 0x9d, 0x18, 0x11, 0x6d, 0xdc, 0x79]);
    pub const GP_LINK: Guid =
        g(0xf30e_3bbe, 0x9ff0, 0x11d1, [0xb6, 0x03, 0x00, 0x00, 0xf8, 0x03, 0x67, 0xc1]);
}

/// SID → display name and Tier-0 classification.
pub struct Principals {
    names: HashMap<Sid, String>,
    tier0: HashSet<Sid>,
    forest_domains: Vec<Sid>,
}

impl Principals {
    pub fn new(ctx: &Context<'_>) -> Self {
        let snap = ctx.snap;
        let mut names: HashMap<Sid, String> = [
            (wk::local_system(), "SYSTEM"),
            (wk::enterprise_dcs(), "Enterprise Domain Controllers"),
            (wk::principal_self(), "SELF"),
            (wk::creator_owner(), "CREATOR OWNER"),
            (wk::everyone(), "Everyone"),
            (wk::authenticated_users(), "Authenticated Users"),
            (Sid::new(5, &[7]), "ANONYMOUS LOGON"),
        ]
        .into_iter()
        .map(|(s, n)| (s, n.to_owned()))
        .collect();
        names.extend(snap.accounts.iter().map(|a| (a.sid.clone(), a.sam.clone())));
        names.extend(snap.groups.iter().map(|g| (g.sid.clone(), g.sam.clone())));

        let d = &snap.domain.sid;
        let mut tier0: HashSet<Sid> = [
            wk::local_system(),
            wk::enterprise_dcs(),
            wk::principal_self(),
            wk::creator_owner(),
            wk::builtin(wk::BUILTIN_ADMINISTRATORS),
            d.with_rid(wk::RID_DOMAIN_ADMINS),
            d.with_rid(wk::RID_DOMAIN_CONTROLLERS),
            d.with_rid(wk::RID_READONLY_DOMAIN_CONTROLLERS),
            d.with_rid(wk::RID_KEY_ADMINS),
        ]
        .into_iter()
        .collect();
        for pg in ctx.privileged_groups() {
            let groups = pg.group.iter().chain(&pg.members.nested_groups);
            tier0.extend(groups.filter_map(|&i| ctx.group(i)).map(|g| g.sid.clone()));
            tier0.extend(
                pg.members
                    .accounts
                    .iter()
                    .filter_map(|&i| snap.accounts.get(i))
                    .map(|a| a.sid.clone()),
            );
            tier0.extend(pg.members.foreign.iter().cloned());
        }
        tier0.extend(
            snap.accounts
                .iter()
                .filter(|a| a.is_domain_controller())
                .map(|a| a.sid.clone()),
        );
        Self {
            names,
            tier0,
            forest_domains: ctx.forest_domain_sids(),
        }
    }

    pub fn name(&self, sid: &Sid) -> String {
        self.names.get(sid).cloned().unwrap_or_else(|| sid.to_string())
    }

    /// Privileged by default or by (transitive) membership in a privileged group.
    pub fn is_tier0(&self, sid: &Sid) -> bool {
        // Forest-root groups (Enterprise RODCs 498, Schema Admins 518, Enterprise
        // Admins 519, Enterprise Key Admins 527) may not be in the snapshot,
        // so they are matched by RID – but only under domains of this forest.
        self.tier0.contains(sid) || forest_rid(&self.forest_domains, sid, &[498, 518, 519, 527])
    }
}

/// `sid` is `<domain>-<rid>` with `rid` in `rids` and `<domain>` in `domains`.
fn forest_rid(domains: &[Sid], sid: &Sid, rids: &[u32]) -> bool {
    sid.rid().is_some_and(|r| rids.contains(&r)) && sid.parent().is_some_and(|d| domains.contains(&d))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    DomainRoot,
    /// Template for all protected users and groups.
    AdminSdHolder,
    Group,
    User,
    Computer,
    /// groupPolicyContainer: any write lets the trustee run code where it applies.
    Gpo,
    /// dnsZone: write/create/delete lets the trustee redirect names (e.g. DC names).
    DnsZone,
}

impl Target {
    fn has_members(self) -> bool {
        matches!(self, Target::Group | Target::AdminSdHolder)
    }
    fn has_credentials(self) -> bool {
        matches!(self, Target::User | Target::Computer | Target::AdminSdHolder)
    }
}

/// Rights in one allow ACE that let the trustee take over the target.
pub fn dangerous_rights(ace: &Ace, t: Target) -> Vec<&'static str> {
    let m = ace.mask;
    if m & r::GENERIC_ALL != 0 || m & r::FULL_CONTROL == r::FULL_CONTROL {
        return vec!["GenericAll"];
    }
    let mut out = Vec::new();
    if m & r::WRITE_DAC != 0 {
        out.push("WriteDacl");
    }
    if m & r::WRITE_OWNER != 0 {
        out.push("WriteOwner");
    }
    if t == Target::DnsZone {
        for (bit, name) in [(r::CREATE_CHILD, "CreateChild"), (r::DELETE_CHILD, "DeleteChild"), (r::DELETE, "Delete")] {
            if m & bit != 0 {
                out.push(name);
            }
        }
    }
    let write = m & (r::WRITE_PROP | r::GENERIC_WRITE) != 0;
    let ext = m & r::CONTROL_ACCESS != 0;
    match ace.object_type {
        None => {
            if write {
                out.push("GenericWrite");
            } else if m & r::SELF != 0 && t.has_members() {
                out.push("Self (u. a. Selbst-Aufnahme in Gruppe)");
            }
            if ext {
                out.push("AllExtendedRights");
            }
        }
        Some(g) => {
            if write {
                let attr = match g {
                    guids::MEMBER if t.has_members() => Some("WriteProperty member"),
                    guids::KEY_CREDENTIAL_LINK if t.has_credentials() => {
                        Some("WriteProperty msDS-KeyCredentialLink")
                    }
                    guids::SPN if t.has_credentials() => Some("WriteProperty servicePrincipalName"),
                    guids::ALLOWED_TO_ACT if matches!(t, Target::Computer) => {
                        Some("WriteProperty msDS-AllowedToActOnBehalfOfOtherIdentity")
                    }
                    guids::GP_LINK if t == Target::DomainRoot => Some("WriteProperty gPLink"),
                    // e.g. gPCFileSysPath (redirects the policy to another share).
                    _ if t == Target::Gpo => Some("WriteProperty (GPO-Attribut)"),
                    _ if t == Target::DnsZone => Some("WriteProperty (Zonenattribut)"),
                    _ => None,
                };
                out.extend(attr);
            }
            if m & r::SELF != 0 && g == guids::MEMBER && t.has_members() {
                out.push("Self-Membership");
            }
            if ext && g == guids::FORCE_CHANGE_PASSWORD && t.has_credentials() {
                out.push("User-Force-Change-Password");
            }
        }
    }
    out
}

pub(super) struct TargetObj<'a> {
    pub(super) name: String,
    pub(super) dn: String,
    pub(super) sid: Option<&'a Sid>,
    pub(super) kind: Target,
    pub(super) sd: Option<&'a Bytes>,
}

fn domain_root<'a>(ctx: &Context<'a>) -> TargetObj<'a> {
    let d = &ctx.snap.domain;
    TargetObj {
        name: d.dns_name.clone(),
        dn: d.dn.clone(),
        sid: None,
        kind: Target::DomainRoot,
        sd: d.security_descriptor.as_ref(),
    }
}

fn admin_sd_holder<'a>(ctx: &Context<'a>) -> TargetObj<'a> {
    TargetObj {
        name: "AdminSDHolder".into(),
        dn: format!("CN=AdminSDHolder,CN=System,{}", ctx.snap.domain.dn),
        sid: None,
        kind: Target::AdminSdHolder,
        sd: ctx.snap.domain.admin_sd_holder_sd.as_ref(),
    }
}

/// Privileged and SDProp-protected groups and accounts, plus all DCs.
fn privileged_objects<'a>(ctx: &Context<'a>) -> Vec<TargetObj<'a>> {
    let snap = ctx.snap;
    let mut groups: BTreeSet<usize> = (0..snap.groups.len())
        .filter(|&i| ctx.is_sdprop_protected_group(i))
        .collect();
    for pg in ctx.privileged_groups() {
        groups.extend(pg.group);
        groups.extend(&pg.members.nested_groups);
    }
    let mut out: Vec<TargetObj<'a>> = groups
        .into_iter()
        .filter_map(|i| snap.groups.get(i))
        .map(|g| TargetObj {
            name: g.sam.clone(),
            dn: g.dn.clone(),
            sid: Some(&g.sid),
            kind: Target::Group,
            sd: g.security_descriptor.as_ref(),
        })
        .collect();
    out.extend(
        ctx.accounts()
            .filter(|&(i, a)| {
                ctx.is_privileged(i) || ctx.is_sdprop_protected_account(i) || a.is_domain_controller()
            })
            .map(|(_, a)| TargetObj {
                name: a.sam.clone(),
                dn: a.dn.clone(),
                sid: Some(&a.sid),
                kind: if a.kind == crate::model::AccountKind::Computer {
                    Target::Computer
                } else {
                    Target::User
                },
                sd: a.security_descriptor.as_ref(),
            }),
    );
    out
}

const NOT_READ: &str = "Security Descriptors nicht erfasst (Snapshot vor Version 0.1 M4 oder \
                        fehlende Leserechte, siehe Hinweise zur Datenerfassung).";

/// Common evaluation of dangerous rights for non-Tier-0 principals.
pub(super) fn rights_outcome(ctx: &Context<'_>, targets: &[TargetObj<'_>], mut severity: Severity) -> Outcome {
    let p = Principals::new(ctx);
    let mut affected = Vec::new();
    // (principal, rights) → targets: SDProp copies the same ACEs to every protected object.
    let mut grouped: BTreeMap<(Sid, String), Vec<&TargetObj<'_>>> = BTreeMap::new();
    let mut read = 0usize;
    let mut broken = Vec::new();
    for t in targets {
        let Some(raw) = t.sd else { continue };
        let sd = match SecurityDescriptor::parse(&raw.0) {
            Ok(sd) => sd,
            Err(e) => {
                broken.push(format!("{}: {e}", t.name));
                continue;
            }
        };
        read += 1;
        if sd.has_null_dacl() {
            severity = Severity::Critical;
            affected.push(AffectedObject::new(
                "Everyone",
                t.dn.clone(),
                format!("auf {}: NULL-DACL – Vollzugriff für alle", t.name),
            ));
        }
        let mut grants: BTreeMap<Sid, (BTreeSet<&str>, bool)> = BTreeMap::new();
        // GPO owners (often delegated GPO creators) implicitly hold WriteDacl.
        // DNS zone owners likewise. Other targets: owners are ACL-005.
        if matches!(t.kind, Target::Gpo | Target::DnsZone)
            && let Some(o) = sd.owner.as_ref().filter(|o| !p.is_tier0(o))
        {
            grants.entry(o.clone()).or_default().0.insert("Besitzer");
        }
        for ace in sd.allow_aces() {
            let Some(sid) = &ace.sid else { continue };
            if p.is_tier0(sid) || Some(sid) == t.sid {
                continue;
            }
            // Authenticated Users/Everyone creating DNS records is the default and
            // reported by DOM-026, not here.
            let rights = if t.kind == Target::DnsZone && (*sid == wk::authenticated_users() || *sid == wk::everyone()) {
                dangerous_rights(&Ace { mask: ace.mask & !r::CREATE_CHILD, ..ace.clone() }, t.kind)
            } else {
                dangerous_rights(ace, t.kind)
            };
            if rights.is_empty() {
                continue;
            }
            let e = grants.entry(sid.clone()).or_default();
            e.0.extend(rights);
            e.1 |= ace.is_inherited();
        }
        for (sid, (rights, inherited)) in grants {
            let rights = rights.into_iter().collect::<Vec<_>>().join(", ");
            grouped.entry((sid, format!("{rights}{}", if inherited { " (geerbt)" } else { "" }))).or_default().push(t);
        }
    }
    let total = affected.len() + grouped.values().map(Vec::len).sum::<usize>();
    affected.extend(grouped.into_iter().map(|((sid, rights), on)| match on.as_slice() {
        [t] => AffectedObject::new(p.name(&sid), t.dn.clone(), format!("auf {}: {rights}", t.name)),
        _ => {
            let names = on.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", ");
            AffectedObject::new(p.name(&sid), sid.to_string(), format!("{rights} auf {} Objekten: {names}", on.len()))
        }
    }));
    if read == 0 {
        return if broken.is_empty() {
            Outcome::NotApplicable(NOT_READ.into())
        } else {
            Outcome::NotApplicable(format!("Security Descriptors nicht auswertbar: {}", broken.join("; ")))
        };
    }
    if affected.is_empty() {
        return Outcome::Pass;
    }
    let mut summary = format!(
        "{total} gefährliche Berechtigungen nicht privilegierter Principals auf {read} geprüften Objekten."
    );
    if !broken.is_empty() {
        summary.push_str(&format!(" Nicht auswertbar: {}.", broken.join("; ")));
    }
    Outcome::Finding {
        severity,
        summary,
        affected,
    }
}

// ---------------------------------------------------------------- ACL-001

pub struct DcSync;

static ACL_001: CheckMeta = CheckMeta {
    id: "ACL-001",
    title: "DCSync-Rechte für nicht standardmäßige Principals",
    category: Category::Acl,
    rationale: "Wer auf dem Domänenobjekt „Replicating Directory Changes“ und „Replicating \
                Directory Changes All“ besitzt, kann per DCSync die Kennwort-Hashes aller Konten \
                einschließlich krbtgt abrufen – ohne Anmeldung an einem DC. Das entspricht der \
                vollständigen Übernahme der Domäne.",
    recommendation: "Die Replikationsrechte nur Domain Controllern, Administrators, Domain Admins \
                     und Enterprise Admins lassen. Fremde Einträge entfernen. Benötigt ein \
                     Dienst sie (z. B. Entra Connect mit Kennwort-Hash-Synchronisation), das Konto \
                     als Tier 0 behandeln: langes Zufallskennwort, Anmeldung nur vom Sync-Server, \
                     Server selbst als Tier 0 schützen.",
    references: &[REF_DCSYNC],
};

/// Default holders of replication rights on the domain root.
fn default_replicator(ctx: &Context<'_>, sid: &Sid) -> bool {
    let d = &ctx.snap.domain.sid;
    *sid == wk::local_system()
        || *sid == wk::enterprise_dcs()
        || *sid == wk::builtin(wk::BUILTIN_ADMINISTRATORS)
        || [wk::RID_DOMAIN_ADMINS, wk::RID_DOMAIN_CONTROLLERS, wk::RID_READONLY_DOMAIN_CONTROLLERS]
            .iter()
            .any(|&rid| *sid == d.with_rid(rid))
        || forest_rid(&ctx.forest_domain_sids(), sid, &[498, 519])
}

/// Server name from the description Entra Connect gives its account
/// ("… running on computer SRV01 configured to synchronize to tenant …").
fn sync_server(description: &str) -> Option<&str> {
    let mut words = description.split_whitespace();
    words.find(|w| w.eq_ignore_ascii_case("computer"))?;
    words.next().map(|w| w.trim_matches(|c: char| !c.is_alphanumeric())).filter(|w| !w.is_empty())
}

impl Check for DcSync {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_001
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let Some(raw) = &ctx.snap.domain.security_descriptor else {
            return Outcome::NotApplicable(NOT_READ.into());
        };
        let sd = match SecurityDescriptor::parse(&raw.0) {
            Ok(sd) => sd,
            Err(e) => return Outcome::NotApplicable(format!("Security Descriptor der Domäne nicht auswertbar: {e}")),
        };
        if sd.has_null_dacl() {
            return Outcome::Finding {
                severity: Severity::Critical,
                summary: "Das Domänenobjekt hat eine NULL-DACL: jeder kann per DCSync alle Kennwort-Hashes abrufen.".into(),
                affected: vec![AffectedObject::new("Everyone", wk::everyone().to_string(), "NULL-DACL")],
            };
        }
        // sid → (Get-Changes, Get-Changes-All)
        let mut rights: BTreeMap<&Sid, (bool, bool)> = BTreeMap::new();
        for ace in sd.allow_aces() {
            let Some(sid) = &ace.sid else { continue };
            let full = ace.mask & r::GENERIC_ALL != 0 || ace.mask & r::FULL_CONTROL == r::FULL_CONTROL;
            let ext = ace.mask & r::CONTROL_ACCESS != 0;
            let any_ext = ext && ace.object_type.is_none();
            let e = rights.entry(sid).or_default();
            e.0 |= full || any_ext || (ext && ace.object_type == Some(guids::GET_CHANGES));
            e.1 |= full || any_ext || (ext && ace.object_type == Some(guids::GET_CHANGES_ALL));
        }
        let p = Principals::new(ctx);
        let mut severity = Severity::High;
        let mut affected = Vec::new();
        for (sid, (changes, all)) in rights {
            if !(changes && all) || default_replicator(ctx, sid) {
                continue;
            }
            let name = p.name(sid);
            let mut detail = if p.is_tier0(sid) {
                "privilegiertes Konto/Gruppe mit expliziten Replikationsrechten".to_owned()
            } else {
                severity = Severity::Critical;
                "NICHT privilegiert".to_owned()
            };
            if name.to_ascii_uppercase().starts_with("MSOL_") {
                detail.push_str("; vermutlich Entra-Connect-Synchronisationskonto");
                let account = ctx.accounts().find(|(_, a)| a.sid == *sid);
                if let Some(server) = account.and_then(|(_, a)| sync_server(a.description.as_deref()?)) {
                    let known = ctx.accounts().any(|(_, a)| a.sam.eq_ignore_ascii_case(&format!("{server}$")));
                    detail.push_str(&format!("; Sync-Server {server}{}", if known { "" } else { " nicht (mehr) in dieser Domäne" }));
                }
            }
            if let Some((_, a)) = ctx.accounts().find(|(_, a)| a.sid == *sid)
                && let Some(idle) = inactive_detail(ctx, a, inactive_limit(ctx))
            {
                detail = format!("{detail}; {idle}, vermutlich nicht mehr benötigt");
            }
            affected.push(AffectedObject::new(name, sid.to_string(), detail));
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!("{} Principals können per DCSync alle Kennwort-Hashes abrufen.", affected.len()),
            affected,
        }
    }
}

// ---------------------------------------------------------------- ACL-002

pub struct DomainRootRights;

static ACL_002: CheckMeta = CheckMeta {
    id: "ACL-002",
    title: "Gefährliche Berechtigungen auf dem Domänenobjekt",
    category: Category::Acl,
    rationale: "GenericAll, GenericWrite, WriteDacl, WriteOwner oder AllExtendedRights auf dem \
                Domänenobjekt erlauben es, sich DCSync-Rechte zu geben, Gruppenrichtlinien zu \
                verknüpfen oder domänenweite Einstellungen zu ändern. Ein solcher Principal ist \
                faktisch Domain Admin.",
    recommendation: "Berechtigungen auf dem Domänenobjekt auf die Standardeinträge zurückführen. \
                     Häufige Altlast: Exchange-Gruppen (Exchange Windows Permissions) mit \
                     WriteDacl – mit den aktuellen Exchange-Updates bzw. /PrepareAD reduzieren.",
    references: &[REF_LEAST_PRIV],
};

impl Check for DomainRootRights {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_002
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        rights_outcome(ctx, &[domain_root(ctx)], Severity::Critical)
    }
}

// ---------------------------------------------------------------- ACL-003

pub struct AdminSdHolderRights;

static ACL_003: CheckMeta = CheckMeta {
    id: "ACL-003",
    title: "Gefährliche Berechtigungen auf AdminSDHolder",
    category: Category::Acl,
    rationale: "Die ACL von AdminSDHolder wird stündlich (SDProp) auf alle geschützten Konten und \
                Gruppen kopiert. Ein zusätzlicher Eintrag dort ist eine klassische Persistenz \
                von Angreifern: Er gibt Kontrolle über alle Domain Admins und stellt sich nach \
                dem Entfernen an den Einzelobjekten selbst wieder her.",
    recommendation: "Nicht standardmäßige Einträge auf CN=AdminSDHolder,CN=System entfernen und \
                     als möglichen Sicherheitsvorfall untersuchen (Änderungszeitpunkt, wer hat \
                     geändert).",
    references: &[REF_ADMINSDHOLDER],
};

impl Check for AdminSdHolderRights {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_003
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        rights_outcome(ctx, &[admin_sd_holder(ctx)], Severity::Critical)
    }
}

// ---------------------------------------------------------------- ACL-004

pub struct PrivilegedObjectRights;

static ACL_004: CheckMeta = CheckMeta {
    id: "ACL-004",
    title: "Gefährliche Berechtigungen auf privilegierten Gruppen, Konten und DCs",
    category: Category::Acl,
    rationale: "Wer eine privilegierte Gruppe ändern, das Kennwort eines Admins zurücksetzen, \
                Shadow Credentials (msDS-KeyCredentialLink) oder RBCD auf einem DC setzen kann, \
                erlangt deren Rechte. Solche Pfade entstehen oft durch Delegationen auf OUs oder \
                durch Konten, die nicht mehr durch AdminSDHolder geschützt sind.",
    recommendation: "Einträge entfernen oder die Principals selbst als Tier 0 behandeln. \
                     Delegationen auf OUs mit privilegierten Objekten prüfen; privilegierte \
                     Konten nur in eigenen, streng berechtigten OUs führen.",
    references: &[REF_LEAST_PRIV, REF_ADMINSDHOLDER],
};

impl Check for PrivilegedObjectRights {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_004
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        rights_outcome(ctx, &privileged_objects(ctx), Severity::High)
    }
}

// ---------------------------------------------------------------- ACL-005

pub struct PrivilegedObjectOwners;

static ACL_005: CheckMeta = CheckMeta {
    id: "ACL-005",
    title: "Besitzer privilegierter Objekte",
    category: Category::Acl,
    rationale: "Der Besitzer eines Objekts darf dessen ACL immer ändern (implizites WriteDacl). \
                Ist ein nicht privilegiertes Konto Besitzer des Domänenobjekts, einer \
                Admin-Gruppe oder eines DCs, kann es sich jederzeit Vollzugriff geben.",
    recommendation: "Besitzer auf Domain Admins (bzw. Enterprise Admins / Administrators) setzen. \
                     Einzelne Admin-Konten als Besitzer ebenfalls ersetzen, damit beim Entzug \
                     der Adminrechte kein Restzugriff bleibt.",
    references: &[REF_LEAST_PRIV],
};

impl Check for PrivilegedObjectOwners {
    fn meta(&self) -> &'static CheckMeta {
        &ACL_005
    }

    fn run(&self, ctx: &Context<'_>) -> Outcome {
        let p = Principals::new(ctx);
        let d = &ctx.snap.domain.sid;
        let forest = ctx.forest_domain_sids();
        let expected = |s: &Sid| {
            *s == wk::local_system()
                || *s == wk::builtin(wk::BUILTIN_ADMINISTRATORS)
                || *s == d.with_rid(wk::RID_DOMAIN_ADMINS)
                || forest_rid(&forest, s, &[wk::RID_ENTERPRISE_ADMINS])
        };
        let mut targets = vec![domain_root(ctx), admin_sd_holder(ctx)];
        targets.extend(privileged_objects(ctx));
        let mut read = 0usize;
        let mut severity = Severity::Low;
        let mut affected = Vec::new();
        for t in &targets {
            let Some(owner) = t
                .sd
                .and_then(|b| SecurityDescriptor::parse(&b.0).ok())
                .and_then(|sd| sd.owner)
            else {
                continue;
            };
            read += 1;
            if expected(&owner) {
                continue;
            }
            let detail = if p.is_tier0(&owner) {
                format!("Besitzer {} (privilegiertes Einzelkonto/-gruppe)", p.name(&owner))
            } else {
                severity = Severity::High;
                format!("Besitzer {} – NICHT privilegiert", p.name(&owner))
            };
            affected.push(AffectedObject::new(t.name.clone(), t.dn.clone(), detail));
        }
        if read == 0 {
            return Outcome::NotApplicable(NOT_READ.into());
        }
        if affected.is_empty() {
            return Outcome::Pass;
        }
        Outcome::Finding {
            severity,
            summary: format!(
                "{} von {read} privilegierten Objekten haben einen unerwarteten Besitzer.",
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
    use crate::model::flags::uac;
    use crate::model::sd::{ace_flags, build};

    fn run(check: &dyn Check, snap: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        check.run(&Context::new(snap, &t))
    }

    fn da() -> Sid {
        dom_sid().with_rid(wk::RID_DOMAIN_ADMINS)
    }

    fn finding(o: Outcome) -> (Severity, Vec<AffectedObject>) {
        match o {
            Outcome::Finding { severity, affected, .. } => (severity, affected),
            other => panic!("Befund erwartet: {other:?}"),
        }
    }

    #[test]
    fn null_dacl_is_critical() {
        let mut snap = base();
        let mut b = build::sd(&da(), &[]);
        b[16..20].copy_from_slice(&0u32.to_le_bytes()); // DACL offset 0, SE_DACL_PRESENT stays set
        snap.domain.security_descriptor = Some(Bytes(b));
        let (sev, aff) = finding(run(&DomainRootRights, &snap));
        assert_eq!(sev, Severity::Critical);
        assert_eq!(aff[0].name, "Everyone");
        let (sev, _) = finding(run(&DcSync, &snap));
        assert_eq!(sev, Severity::Critical);
    }

    #[test]
    fn forest_root_rids_only_from_own_forest() {
        let mut snap = base();
        let parent: Sid = "S-1-5-21-7-8-9".parse().unwrap();
        snap.trusts.push(crate::model::Trust {
            partner: "root.example".into(),
            flat_name: None,
            direction: 3,
            trust_type: 2,
            attributes: crate::model::flags::trust_attributes::WITHIN_FOREST,
            sid: Some(parent.clone()),
            when_created: None,
            supported_enc_types: None,
            when_changed: None,
        });
        let t = Thresholds::default();
        let ctx = Context::new(&snap, &t);
        let p = Principals::new(&ctx);
        assert!(p.is_tier0(&dom_sid().with_rid(wk::RID_ENTERPRISE_ADMINS)));
        assert!(p.is_tier0(&parent.with_rid(wk::RID_ENTERPRISE_ADMINS)));
        // Enterprise Admins of a trusted foreign forest are not Tier 0 here.
        let foreign: Sid = "S-1-5-21-9-9-9-519".parse().unwrap();
        assert!(!p.is_tier0(&foreign));
    }

    #[test]
    fn rights_classification() {
        let s = dom_sid().with_rid(2000);
        let gw = build::allow(&s, r::READ_CONTROL | r::WRITE_PROP | r::SELF);
        assert_eq!(dangerous_rights(&gw, Target::Group), vec!["GenericWrite"]);
        let full = build::allow(&s, r::FULL_CONTROL);
        assert_eq!(dangerous_rights(&full, Target::User), vec!["GenericAll"]);
        let self_member = build::allow_object(&s, r::SELF, guids::MEMBER);
        assert_eq!(dangerous_rights(&self_member, Target::Group), vec!["Self-Membership"]);
        assert!(dangerous_rights(&self_member, Target::User).is_empty());
        let gplink = build::allow_object(&s, r::WRITE_PROP, guids::GP_LINK);
        assert_eq!(dangerous_rights(&gplink, Target::DomainRoot), vec!["WriteProperty gPLink"]);
        assert!(dangerous_rights(&gplink, Target::Group).is_empty());
        let read = build::allow(&s, r::READ_PROP | r::READ_CONTROL | r::LIST_CHILDREN);
        assert!(dangerous_rights(&read, Target::DomainRoot).is_empty());
        let wd = build::allow(&s, r::WRITE_DAC | r::WRITE_OWNER);
        assert_eq!(dangerous_rights(&wd, Target::Computer), vec!["WriteDacl", "WriteOwner"]);
    }

    #[test]
    fn dcsync() {
        let mut snap = base();
        assert!(matches!(run(&DcSync, &snap), Outcome::NotApplicable(_)));
        let msol = user("MSOL_abc123", 2001);
        let half = user("halfsync", 2002);
        let (ms, hs) = (msol.sid.clone(), half.sid.clone());
        snap.accounts.extend([msol, half]);
        let ca = r::CONTROL_ACCESS;
        snap.domain.security_descriptor = Some(Bytes(build::sd(
            &da(),
            &[
                build::allow(&da(), r::FULL_CONTROL),
                build::allow_object(&wk::enterprise_dcs(), ca, guids::GET_CHANGES),
                build::allow_object(&wk::enterprise_dcs(), ca, guids::GET_CHANGES_ALL),
                build::allow_object(&ms, ca, guids::GET_CHANGES),
                build::allow_object(&ms, ca, guids::GET_CHANGES_ALL),
                build::allow_object(&hs, ca, guids::GET_CHANGES),
            ],
        )));
        let (sev, aff) = finding(run(&DcSync, &snap));
        assert_eq!(sev, Severity::Critical);
        assert_eq!(aff.len(), 1);
        assert_eq!(aff[0].name, "MSOL_abc123");
        assert!(aff[0].detail.contains("Entra"));
        assert!(!aff[0].detail.contains("letzte Aktivität"));
        let i = snap.accounts.iter().position(|a| a.sid == ms).unwrap();
        snap.accounts[i].last_logon_timestamp = Some(days_ago(1183));
        let (_, aff) = finding(run(&DcSync, &snap));
        assert!(aff[0].detail.contains("letzte Aktivität vor 1183 Tagen"));
        assert!(!aff[0].detail.contains("Sync-Server"));
        snap.accounts[i].description = Some("Account created by … running on computer 'SRVOLD' configured to synchronize to tenant x.".into());
        let (_, aff) = finding(run(&DcSync, &snap));
        assert!(aff[0].detail.contains("Sync-Server SRVOLD nicht (mehr) in dieser Domäne"));
        snap.accounts.push(computer("SRVOLD", 2003));
        let (_, aff) = finding(run(&DcSync, &snap));
        assert!(aff[0].detail.contains("Sync-Server SRVOLD;"));
    }

    #[test]
    fn same_right_on_several_objects_is_one_row() {
        let snap = base();
        let sid = dom_sid().with_rid(1300);
        let sd = Bytes(build::sd(&da(), &[build::allow(&sid, r::FULL_CONTROL)]));
        let target = |name: &str| TargetObj { name: name.into(), dn: format!("CN={name}"), sid: None, kind: Target::Group, sd: Some(&sd) };
        let t = Thresholds::default();
        let out = |targets: &[TargetObj<'_>]| match rights_outcome(&Context::new(&snap, &t), targets, Severity::High) {
            Outcome::Finding { summary, affected, .. } => (summary, affected),
            o => panic!("Fund erwartet: {o:?}"),
        };
        let (summary, aff) = out(&[target("G1"), target("G2")]);
        assert!(summary.starts_with("2 gefährliche"));
        assert_eq!(aff.len(), 1);
        assert_eq!(aff[0].detail, "GenericAll auf 2 Objekten: G1, G2");
        assert_eq!(out(&[target("G1")]).1[0].detail, "auf G1: GenericAll");
    }

    #[test]
    fn domain_root_and_admin_sd_holder() {
        let mut snap = base();
        let helpdesk = group("Helpdesk", dom_sid().with_rid(1300), &[]);
        let hd = helpdesk.sid.clone();
        snap.groups.push(helpdesk);
        let mut inherit_only = build::allow(&wk::everyone(), r::GENERIC_ALL);
        inherit_only.flags = ace_flags::INHERIT_ONLY | ace_flags::CONTAINER_INHERIT;
        snap.domain.security_descriptor = Some(Bytes(build::sd(
            &da(),
            &[
                build::allow(&da(), r::FULL_CONTROL),
                build::allow(&wk::authenticated_users(), r::READ_PROP | r::LIST_CHILDREN),
                inherit_only,
                build::allow(&hd, r::WRITE_DAC),
            ],
        )));
        let (sev, aff) = finding(run(&DomainRootRights, &snap));
        assert_eq!(sev, Severity::Critical);
        assert_eq!(aff.len(), 1);
        assert_eq!(aff[0].name, "Helpdesk");
        assert_eq!(aff[0].detail, "auf corp.example: WriteDacl");

        assert!(matches!(run(&AdminSdHolderRights, &snap), Outcome::NotApplicable(_)));
        snap.domain.admin_sd_holder_sd = Some(Bytes(build::sd(
            &da(),
            &[build::allow_object(&hd, r::WRITE_PROP, guids::MEMBER)],
        )));
        let (sev, aff) = finding(run(&AdminSdHolderRights, &snap));
        assert_eq!(sev, Severity::Critical);
        assert!(aff[0].detail.contains("WriteProperty member"));
    }

    #[test]
    fn privileged_objects_rights_and_owners() {
        let mut snap = base();
        let eve = user("eve", 2100);
        let eve_sid = eve.sid.clone();
        snap.accounts.push(eve);
        let mut dc = computer("DC01", 1000);
        dc.uac = uac::SERVER_TRUST_ACCOUNT;
        dc.security_descriptor = Some(Bytes(build::sd(
            &da(),
            &[build::allow(&eve_sid, r::READ_CONTROL | r::WRITE_PROP | r::SELF)],
        )));
        snap.accounts.push(dc);
        // Non-privileged computer: not a target even with bad ACL.
        let mut ws = computer("WS01", 1001);
        ws.security_descriptor = Some(Bytes(build::sd(&eve_sid, &[build::allow(&eve_sid, r::FULL_CONTROL)])));
        snap.accounts.push(ws);
        let admin = idx(&snap, "Administrator");
        let admin_sid = snap.accounts[admin].sid.clone();
        snap.accounts[admin].security_descriptor = Some(Bytes(build::sd(
            &admin_sid,
            &[build::allow_object(&eve_sid, r::CONTROL_ACCESS, guids::FORCE_CHANGE_PASSWORD)],
        )));
        let da_idx = snap.groups.iter().position(|g| g.sid == da()).unwrap();
        snap.groups[da_idx].security_descriptor = Some(Bytes(build::sd(&eve_sid, &[])));

        let (sev, aff) = finding(run(&PrivilegedObjectRights, &snap));
        assert_eq!(sev, Severity::High);
        let details: Vec<_> = aff.iter().map(|a| a.detail.as_str()).collect();
        assert_eq!(
            details,
            vec!["auf DC01$: GenericWrite", "auf Administrator: User-Force-Change-Password"]
        );
        assert!(aff.iter().all(|a| a.name == "eve"));

        let (sev, aff) = finding(run(&PrivilegedObjectOwners, &snap));
        assert_eq!(sev, Severity::High);
        let names: Vec<_> = aff.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, vec!["Domain Admins", "Administrator"]);
        assert!(aff[0].detail.contains("NICHT privilegiert"));
        assert!(aff[1].detail.contains("privilegiertes Einzelkonto"));
    }

    #[test]
    fn unparseable_descriptor_is_not_applicable() {
        let mut snap = base();
        snap.domain.security_descriptor = Some(Bytes(vec![9, 9]));
        assert!(matches!(run(&DomainRootRights, &snap), Outcome::NotApplicable(m) if m.contains("nicht auswertbar")));
        assert!(matches!(run(&DcSync, &snap), Outcome::NotApplicable(_)));
    }
}
