//! Collects everything once into a [`Snapshot`]. Only bulk queries; the only
//! per-object queries are range retrieval for groups with >1500 members.

pub mod dns;
mod misc;
pub mod parse;
pub mod sysvol;
pub mod sysvol_policy;

use crate::error::{AdqError, Result};
use crate::ldap::entry::RangedChunk;
use crate::ldap::rootdse::RootDse;
use std::collections::HashMap;

use crate::ldap::{
    Directory, RawEntry, Scope, SearchRequest, dn_to_dns, escape_filter_value, sd_flags,
};
use crate::model::flags::uac;
use crate::model::sid::well_known::{
    RID_ENTERPRISE_ADMINS, RID_GROUP_POLICY_CREATOR_OWNERS, RID_SCHEMA_ADMINS,
};
use crate::model::{
    Account, Bytes, DomainInfo, ForestInfo, Group, GroupPolicy, OrgUnit, OrgUnits, Rodc, SNAPSHOT_FORMAT_VERSION, Sid,
    Snapshot,
    pki::{CaCert, Pki},
    sd::SecurityDescriptor,
    x509,
};

/// Safety net against servers that never finish a range sequence.
const MAX_RANGE_ROUNDS: usize = 10_000;
pub const ATTR_SD: &str = "nTSecurityDescriptor";
pub const GROUP_FILTER: &str = "(objectClass=group)";

#[derive(Debug, Clone)]
pub struct CollectMeta {
    pub server: String,
    pub collected_as: String,
    pub collected_at: i64,
}

pub fn collect<D: Directory + ?Sized>(
    dir: &mut D,
    root: &RootDse,
    meta: CollectMeta,
    progress: &mut dyn FnMut(&str),
) -> Result<Snapshot> {
    let mut warnings = Vec::new();
    let domain_dn = root.default_nc.as_str();

    progress("Domänenobjekt und Standard-Kennwortrichtlinie …");
    let dom = base_entry(dir, domain_dn, parse::DOMAIN_ATTRS)?
        .ok_or_else(|| AdqError::NoSuchObject(domain_dn.to_owned()))?;
    let sid_bytes = dom
        .first_bytes("objectSid")
        .ok_or_else(|| AdqError::missing(domain_dn, "objectSid"))?;
    let domain_sid = Sid::from_bytes(sid_bytes)
        .map_err(|e| AdqError::invalid(domain_dn, "objectSid", e.to_string()))?;

    let netbios_name = lookup_netbios(dir, root).unwrap_or_else(|e| {
        warnings.push(format!("NetBIOS-Name nicht ermittelbar: {e}"));
        None
    });

    progress("Gesamtstruktur: AD-Papierkorb, LAPS-Schema …");
    let recycle_bin_enabled = recycle_bin(dir, &root.config_nc).unwrap_or_else(|e| {
        warnings.push(format!("AD-Papierkorb-Status nicht lesbar: {e}"));
        None
    });
    let ds_heuristics = ds_heuristics(dir, &root.config_nc).unwrap_or_else(|e| {
        warnings.push(format!("dSHeuristics nicht lesbar: {e}"));
        None
    });
    let (legacy_laps, windows_laps) = laps_schema(dir, &root.schema_nc).unwrap_or_else(|e| {
        warnings.push(format!("LAPS-Schema nicht prüfbar: {e}"));
        (false, false)
    });

    progress("Konten (Benutzer, Computer, Dienstkonten) …");
    let attrs = parse::account_attrs(legacy_laps, windows_laps);
    let entries = dir.search(&SearchRequest::new(
        domain_dn,
        Scope::Subtree,
        parse::ACCOUNT_FILTER,
        &attrs,
    ))?;
    let mut accounts = Vec::with_capacity(entries.len());
    for e in &entries {
        match parse::parse_account(e) {
            Ok(a) => accounts.push(a),
            Err(err) => warnings.push(format!("Konto übersprungen: {err}")),
        }
    }
    progress(&format!("  {} Konten", accounts.len()));

    progress("Gruppen und Mitgliedschaften …");
    let mut groups = read_groups(dir, domain_dn, GROUP_FILTER, &mut warnings)?;
    progress(&format!("  {} Gruppen", groups.len()));

    let system_dn = format!("CN=System,{domain_dn}");
    progress("Security Descriptors (Domäne, AdminSDHolder, privilegierte Objekte) …");
    let domain_sd = read_sd(dir, domain_dn, &mut warnings);
    let admin_sd_holder_sd = read_sd(dir, &format!("CN=AdminSDHolder,{system_dn}"), &mut warnings);
    attach_privileged_sds(dir, domain_dn, &domain_sid, &mut accounts, &mut groups, &mut warnings);
    // shortcut: no range retrieval; the domain head has far fewer than 1000 attributes.
    let backup_meta = match base_entry(dir, domain_dn, &["msDS-ReplAttributeMetaData"]) {
        Ok(Some(e)) => e.strs("msDS-ReplAttributeMetaData").ok().and_then(|v| parse::repl_meta(&v, "dSASignature")),
        Ok(None) => None,
        Err(e) => {
            warnings.push(format!("Replikationsmetadaten (letzte Sicherung) nicht lesbar: {e}"));
            None
        }
    };

    progress("Foreign Security Principals, Trusts, FGPP …");
    let foreign_principals = optional_list(
        dir,
        &SearchRequest::new(
            &format!("CN=ForeignSecurityPrincipals,{domain_dn}"),
            Scope::OneLevel,
            "(objectClass=foreignSecurityPrincipal)",
            &["objectSid"],
        ),
        parse::parse_foreign_principal,
        "Foreign Security Principals",
        &mut warnings,
    );
    let trusts = optional_list(
        dir,
        &SearchRequest::new(
            &system_dn,
            Scope::OneLevel,
            "(objectClass=trustedDomain)",
            parse::TRUST_ATTRS,
        ),
        parse::parse_trust,
        "Trusts",
        &mut warnings,
    );
    let fine_grained_policies = optional_list(
        dir,
        &SearchRequest::new(
            &format!("CN=Password Settings Container,{system_dn}"),
            Scope::OneLevel,
            "(objectClass=msDS-PasswordSettings)",
            parse::PSO_ATTRS,
        ),
        parse::parse_pso,
        "Fine-Grained Password Policies",
        &mut warnings,
    );
    if fine_grained_policies.is_empty() {
        warnings.push(
            "Keine FGPP sichtbar. PSOs sind standardmäßig nur für Domain Admins lesbar; \
             bei Lauf als Nicht-Admin ist das Ergebnis evtl. unvollständig."
                .into(),
        );
    }

    progress("AD CS: Zertifizierungsstellen und Vorlagen …");
    let pki = collect_pki(dir, &root.config_nc, &mut warnings);

    progress("Gruppenrichtlinienobjekte und Verknüpfungen …");
    let group_policy = collect_gpos(dir, domain_dn, &mut warnings);

    progress("Standardcontainer und Organisationseinheiten …");
    let org_units = collect_org_units(dir, domain_dn, &dom, &mut warnings);
    progress("DNS-Zonen …");
    let dns_zones = dns::collect(
        dir,
        &[
            format!("DC=DomainDnsZones,{domain_dn}"),
            format!("DC=ForestDnsZones,{}", root.root_domain_nc),
            format!("CN=MicrosoftDNS,{system_dn}"),
        ],
        &mut warnings,
    );
    progress("RODC-Kennwortreplikationsrichtlinien …");
    let rodcs = collect_rodcs(dir, domain_dn, &mut warnings);
    progress("Smartcard-Rotation, SYSVOL-Replikation, Java-Schema, Anzeigespezifizierer …");
    let misc = misc::collect_misc(dir, root, &mut warnings);

    Ok(Snapshot {
        format_version: SNAPSHOT_FORMAT_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        collected_at: meta.collected_at,
        server: meta.server,
        collected_as: meta.collected_as,
        domain: DomainInfo {
            dns_name: dn_to_dns(domain_dn),
            netbios_name,
            dn: domain_dn.to_owned(),
            sid: domain_sid,
            functional_level: root.domain_functionality,
            dc_functional_level: root.dc_functionality,
            machine_account_quota: dom.first_i64("ms-DS-MachineAccountQuota")?,
            password_policy: parse::parse_domain_policy(&dom)?,
            security_descriptor: domain_sd,
            admin_sd_holder_sd,
            backup_meta,
        },
        forest: ForestInfo {
            root_domain_dn: root.root_domain_nc.clone(),
            root_domain_dns: dn_to_dns(&root.root_domain_nc),
            root_domain_sid: None,
            configuration_dn: root.config_nc.clone(),
            schema_dn: root.schema_nc.clone(),
            functional_level: root.forest_functionality,
            recycle_bin_enabled,
            legacy_laps_schema: legacy_laps,
            windows_laps_schema: windows_laps,
            ds_heuristics,
        },
        accounts,
        groups,
        foreign_principals,
        trusts,
        fine_grained_policies,
        pki,
        sysvol: None,
        group_policy,
        org_units,
        dns_zones,
        rodcs,
        misc,
        warnings,
    })
}

/// Default containers from wellKnownObjects plus every OU with the result of
/// the deletion-protection test. Unreadable OU search → warning and None.
fn collect_org_units<D: Directory + ?Sized>(
    dir: &mut D,
    domain_dn: &str,
    dom: &RawEntry,
    warnings: &mut Vec<String>,
) -> Option<OrgUnits> {
    let wk = dom.strs("wellKnownObjects").unwrap_or_default();
    let req = SearchRequest::new(domain_dn, Scope::Subtree, "(objectClass=organizationalUnit)", &[ATTR_SD])
        .with_sd_flags(sd_flags::OWNER_AND_DACL);
    let entries = match dir.search(&req) {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("Organisationseinheiten nicht lesbar: {e}"));
            return None;
        }
    };
    let ous = entries
        .iter()
        .map(|e| OrgUnit {
            dn: e.dn.clone(),
            protected: e
                .first_bytes(ATTR_SD)
                .and_then(|b| SecurityDescriptor::parse(b).ok())
                .map(|sd| sd.protects_from_deletion()),
            security_descriptor: e.first_bytes(ATTR_SD).map(|b| Bytes(b.to_vec())),
        })
        .collect();
    Some(OrgUnits {
        default_computers_dn: parse::well_known_dn(&wk, parse::WK_COMPUTERS),
        default_users_dn: parse::well_known_dn(&wk, parse::WK_USERS),
        ous,
    })
}

/// Child domain only: Enterprise and Schema Admins live in the forest root.
/// Reads the root domain SID and both groups from a Global Catalog (`member`
/// of universal groups is replicated there) and adds them to the snapshot.
/// Members from the root domain stay unresolved DNs; members from this
/// domain resolve to its accounts.
pub fn add_forest_root_groups<D: Directory + ?Sized>(gc: &mut D, snap: &mut Snapshot) -> Result<()> {
    let root_dn = snap.forest.root_domain_dn.clone();
    let root = base_entry(gc, &root_dn, &["objectSid"])?
        .ok_or_else(|| AdqError::NoSuchObject(root_dn.clone()))?;
    let bytes = root
        .first_bytes("objectSid")
        .ok_or_else(|| AdqError::missing(&root_dn, "objectSid"))?;
    let root_sid = Sid::from_bytes(bytes)
        .map_err(|e| AdqError::invalid(&root_dn, "objectSid", e.to_string()))?;
    let filter = format!(
        "(|(objectSid={})(objectSid={}))",
        sid_filter_value(&root_sid.with_rid(RID_ENTERPRISE_ADMINS)),
        sid_filter_value(&root_sid.with_rid(RID_SCHEMA_ADMINS))
    );
    let groups = read_groups(gc, &root_dn, &filter, &mut snap.warnings)?;
    snap.forest.root_domain_sid = Some(root_sid);
    snap.groups.extend(groups);
    Ok(())
}

/// Groups incl. complete `member` (range retrieval); broken entries → warning.
fn read_groups<D: Directory + ?Sized>(
    dir: &mut D,
    base: &str,
    filter: &str,
    warnings: &mut Vec<String>,
) -> Result<Vec<Group>> {
    let entries = dir.search(&SearchRequest::new(base, Scope::Subtree, filter, parse::GROUP_ATTRS))?;
    let mut groups = Vec::with_capacity(entries.len());
    for mut e in entries {
        if let Some(first) = e.take_ranged("member")? {
            let all = complete_range(dir, &e.dn, "member", first)?;
            e.set("member", all);
        }
        match parse::parse_group(&e) {
            Ok(g) => groups.push(g),
            Err(err) => warnings.push(format!("Gruppe übersprungen: {err}")),
        }
    }
    Ok(groups)
}

/// Binary SID as LDAP filter value (\01\05\00…).
fn sid_filter_value(sid: &Sid) -> String {
    sid.to_bytes().iter().map(|b| format!("\\{b:02x}")).collect()
}

/// Base search; `Ok(None)` if the object does not exist.
fn base_entry<D: Directory + ?Sized>(
    dir: &mut D,
    dn: &str,
    attrs: &[&str],
) -> Result<Option<RawEntry>> {
    match dir.search(&SearchRequest::new(dn, Scope::Base, "(objectClass=*)", attrs)) {
        Ok(v) => Ok(v.into_iter().next()),
        Err(AdqError::NoSuchObject(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Owner + DACL of one object; failures become warnings.
fn read_sd<D: Directory + ?Sized>(
    dir: &mut D,
    dn: &str,
    warnings: &mut Vec<String>,
) -> Option<Bytes> {
    let req = SearchRequest::new(dn, Scope::Base, "(objectClass=*)", &[ATTR_SD])
        .with_sd_flags(sd_flags::OWNER_AND_DACL);
    match dir.search(&req) {
        Ok(v) => {
            let sd = v.first().and_then(|e| e.first_bytes(ATTR_SD)).map(|b| Bytes(b.to_vec()));
            if sd.is_none() {
                warnings.push(format!("Security Descriptor von {dn} nicht lesbar."));
            }
            sd
        }
        Err(e) => {
            warnings.push(format!("Security Descriptor von {dn} nicht lesbar: {e}"));
            None
        }
    }
}

/// One bulk query for the SDs of objects the ACL checks look at: everything
/// with adminCount=1 (SDProp-protected), DCs/RODCs, and the privileged groups
/// SDProp does not protect (Group Policy Creator Owners, DnsAdmins).
/// shortcut: members of only those two groups have no adminCount and are not
/// covered; extend the filter if that matters.
fn attach_privileged_sds<D: Directory + ?Sized>(
    dir: &mut D,
    domain_dn: &str,
    domain_sid: &Sid,
    accounts: &mut [Account],
    groups: &mut [Group],
    warnings: &mut Vec<String>,
) {
    let gpco = sid_filter_value(&domain_sid.with_rid(RID_GROUP_POLICY_CREATOR_OWNERS));
    let filter = format!(
        "(|(adminCount=1)(userAccountControl:1.2.840.113556.1.4.803:={})(userAccountControl:1.2.840.113556.1.4.803:={})(objectSid={gpco})(sAMAccountName=DnsAdmins))",
        uac::SERVER_TRUST_ACCOUNT,
        uac::PARTIAL_SECRETS_ACCOUNT
    );
    let req = SearchRequest::new(domain_dn, Scope::Subtree, &filter, &[ATTR_SD])
        .with_sd_flags(sd_flags::OWNER_AND_DACL);
    let entries = match dir.search(&req) {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("Security Descriptors privilegierter Objekte nicht lesbar: {e}"));
            return;
        }
    };
    let mut by_dn: HashMap<String, Vec<u8>> = entries
        .into_iter()
        .filter_map(|e| {
            let sd = e.first_bytes(ATTR_SD)?.to_vec();
            Some((e.dn.to_ascii_lowercase(), sd))
        })
        .collect();
    for a in accounts.iter_mut() {
        a.security_descriptor = by_dn.remove(&a.dn.to_ascii_lowercase()).map(Bytes);
    }
    for g in groups.iter_mut() {
        g.security_descriptor = by_dn.remove(&g.dn.to_ascii_lowercase()).map(Bytes);
    }
}

/// Search whose failure is not fatal. Missing container → empty list;
/// other errors → warning.
fn optional_list<D: Directory + ?Sized, T>(
    dir: &mut D,
    req: &SearchRequest,
    parse: fn(&RawEntry) -> Result<T>,
    what: &str,
    warnings: &mut Vec<String>,
) -> Vec<T> {
    let entries = match dir.search(req) {
        Ok(v) => v,
        Err(AdqError::NoSuchObject(_)) => return Vec::new(),
        Err(e) => {
            warnings.push(format!("{what} nicht lesbar: {e}"));
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(entries.len());
    for e in &entries {
        match parse(e) {
            Ok(v) => out.push(v),
            Err(err) => warnings.push(format!("{what}: Eintrag übersprungen: {err}")),
        }
    }
    out
}

/// AD returns at most MaxValRange (default 1500) values of a multi-valued
/// attribute; the rest is fetched with "member;range=<start>-*".
fn complete_range<D: Directory + ?Sized>(
    dir: &mut D,
    dn: &str,
    attr: &str,
    first: RangedChunk,
) -> Result<Vec<Vec<u8>>> {
    let mut values = first.values;
    let mut next_end = first.end;
    for _ in 0..MAX_RANGE_ROUNDS {
        let Some(end) = next_end else {
            return Ok(values);
        };
        let start = end.saturating_add(1);
        let ranged_attr = format!("{attr};range={start}-*");
        let Some(mut e) = base_entry(dir, dn, &[ranged_attr.as_str()])? else {
            return Err(AdqError::NoSuchObject(dn.to_owned()));
        };
        let Some(chunk) = e.take_ranged(attr)? else {
            return Ok(values);
        };
        if chunk.start != start {
            return Err(AdqError::invalid(dn, attr, "unerwarteter Range-Start"));
        }
        values.extend(chunk.values);
        next_end = chunk.end;
    }
    Err(AdqError::invalid(dn, attr, "Range-Retrieval endet nicht"))
}

fn lookup_netbios<D: Directory + ?Sized>(dir: &mut D, root: &RootDse) -> Result<Option<String>> {
    let filter = format!(
        "(&(objectClass=crossRef)(nCName={}))",
        escape_filter_value(&root.default_nc)
    );
    let entries = dir.search(&SearchRequest::new(
        &format!("CN=Partitions,{}", root.config_nc),
        Scope::OneLevel,
        &filter,
        &["nETBIOSName"],
    ))?;
    match entries.first() {
        Some(e) => Ok(e.first_str("nETBIOSName")?.map(str::to_owned)),
        None => Ok(None),
    }
}

/// Recycle Bin feature object; msDS-EnabledFeatureBL is non-empty when enabled.
fn recycle_bin<D: Directory + ?Sized>(dir: &mut D, config_nc: &str) -> Result<Option<bool>> {
    let dn = format!(
        "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,{config_nc}"
    );
    Ok(base_entry(dir, &dn, &["msDS-EnabledFeatureBL"])?.map(|e| e.has("msDS-EnabledFeatureBL")))
}

/// AD CS from the configuration partition: enterprise CAs, templates and the
/// SDs ESC4/ESC5 look at. Unreadable → warning and None (checks n/a);
/// no CA → empty `Pki`.
fn collect_pki<D: Directory + ?Sized>(dir: &mut D, config_nc: &str, warnings: &mut Vec<String>) -> Option<Pki> {
    let pks = format!("CN=Public Key Services,CN=Services,{config_nc}");
    let mut pki = Pki::default();
    let cas = onelevel_with_sd(
        dir,
        &format!("CN=Enrollment Services,{pks}"),
        "(objectClass=pKIEnrollmentService)",
        parse::CA_ATTRS,
    );
    match cas {
        Ok(v) => {
            for e in &v {
                match parse::parse_ca(e) {
                    Ok(c) => pki.authorities.push(c),
                    Err(err) => warnings.push(format!("Zertifizierungsstelle übersprungen: {err}")),
                }
            }
        }
        Err(e) => {
            warnings.push(format!("AD CS nicht lesbar: {e}"));
            return None;
        }
    }
    if pki.authorities.is_empty() {
        return Some(pki);
    }
    let templates_dn = format!("CN=Certificate Templates,{pks}");
    match onelevel_with_sd(dir, &templates_dn, "(objectClass=pKICertificateTemplate)", parse::TEMPLATE_ATTRS) {
        Ok(v) => {
            for e in &v {
                match parse::parse_template(e) {
                    Ok(t) => pki.templates.push(t),
                    Err(err) => warnings.push(format!("Zertifikatvorlage übersprungen: {err}")),
                }
            }
        }
        Err(e) => {
            warnings.push(format!("Zertifikatvorlagen nicht lesbar: {e}"));
            return None;
        }
    }
    let oid_req = SearchRequest::new(
        &format!("CN=OID,{pks}"),
        Scope::OneLevel,
        "(&(objectClass=msPKI-Enterprise-Oid)(msDS-OIDToGroupLink=*))",
        parse::OID_LINK_ATTRS,
    );
    pki.oid_group_links = match dir.search(&oid_req) {
        Ok(v) => Some(
            v.iter()
                .filter_map(|e| {
                    parse::parse_oid_link(e)
                        .map_err(|err| warnings.push(format!("Ausstellungsrichtlinie übersprungen: {err}")))
                        .ok()
                })
                .collect(),
        ),
        Err(AdqError::NoSuchObject(_)) => Some(Vec::new()),
        Err(e) => {
            warnings.push(format!("Ausstellungsrichtlinien (CN=OID) nicht lesbar: {e}"));
            None
        }
    };
    (pki.ca_certs, pki.ca_certs_unreadable) = collect_ca_certs(dir, &pks, warnings);
    pki.ntauth_sd = read_sd(dir, &format!("CN=NTAuthCertificates,{pks}"), warnings);
    pki.templates_container_sd = read_sd(dir, &templates_dn, warnings);
    Some(pki)
}

/// cACertificate of enterprise CAs, root CAs and AIA (intermediates), reduced
/// to derived facts. A container that cannot be read → warning and None
/// (checks n/a); unparseable certificates are skipped with a warning.
fn collect_ca_certs<D: Directory + ?Sized>(dir: &mut D, pks: &str, warnings: &mut Vec<String>) -> (Option<Vec<CaCert>>, u32) {
    let mut unreadable = 0;
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for container in ["Enrollment Services", "Certification Authorities", "AIA"] {
        let req = SearchRequest::new(
            &format!("CN={container},{pks}"),
            Scope::OneLevel,
            "(cACertificate=*)",
            &["cn", "cACertificate"],
        );
        let entries = match dir.search(&req) {
            Ok(v) => v,
            Err(AdqError::NoSuchObject(_)) => continue,
            Err(e) => {
                warnings.push(format!("CA-Zertifikate ({container}) nicht lesbar: {e}"));
                return (None, unreadable);
            }
        };
        for e in &entries {
            for der in e.values("cACertificate") {
                if !seen.insert(der.clone()) {
                    continue; // same certificate in several containers
                }
                match x509::parse(der) {
                    Some(f) => out.push(CaCert {
                        source: container.to_owned(),
                        dn: e.dn.clone(),
                        subject_cn: if f.subject_cn.is_empty() { e.first_str("cn").ok().flatten().unwrap_or("").to_owned() } else { f.subject_cn },
                        is_root: f.self_signed,
                        key_alg: f.key_alg,
                        key_bits: f.key_bits,
                        exponent: f.exponent,
                        sig_hash: f.sig_hash,
                        sig_oid: f.sig_oid,
                        not_after: f.not_after,
                    }),
                    None => {
                        unreadable += 1;
                        warnings.push(format!("CA-Zertifikat in {} nicht lesbar (kein gültiges X.509).", e.dn));
                    }
                }
            }
        }
    }
    (Some(out), unreadable)
}

/// GPO objects with owner + DACL and the links on the domain root and on
/// OU=Domain Controllers. Unreadable GPO container → warning and None.
fn collect_gpos<D: Directory + ?Sized>(dir: &mut D, domain_dn: &str, warnings: &mut Vec<String>) -> Option<GroupPolicy> {
    let base = format!("CN=Policies,CN=System,{domain_dn}");
    let entries = match onelevel_with_sd(dir, &base, "(objectClass=groupPolicyContainer)", parse::GPO_ATTRS) {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("Gruppenrichtlinienobjekte nicht lesbar: {e}"));
            return None;
        }
    };
    let mut gp = GroupPolicy::default();
    for e in &entries {
        match parse::parse_gpo(e) {
            Ok(g) => gp.gpos.push(g),
            Err(err) => warnings.push(format!("GPO übersprungen: {err}")),
        }
    }
    let mut links = |dn: &str| match base_entry(dir, dn, &["gPLink"]) {
        Ok(Some(e)) => e.first_str("gPLink").ok().flatten().map(parse::gp_link_guids).unwrap_or_default(),
        Ok(None) => Vec::new(),
        Err(err) => {
            warnings.push(format!("gPLink von {dn} nicht lesbar: {err}"));
            Vec::new()
        }
    };
    gp.domain_links = links(domain_dn);
    gp.dc_ou_links = links(&format!("OU=Domain Controllers,{domain_dn}"));
    Some(gp)
}

/// Password replication policy of all RODCs. Unreadable → warning and None;
/// no RODC (or no search result) → empty list.
/// shortcut: msDS-RevealOnDemandGroup/NeverRevealGroup without range retrieval,
/// lists over 1500 entries are unrealistic; upgrade if one shows up.
fn collect_rodcs<D: Directory + ?Sized>(
    dir: &mut D,
    domain_dn: &str,
    warnings: &mut Vec<String>,
) -> Option<Vec<Rodc>> {
    let req = SearchRequest::new(domain_dn, Scope::Subtree, parse::RODC_FILTER, parse::RODC_ATTRS);
    let entries = match dir.search(&req) {
        Ok(v) => v,
        Err(AdqError::NoSuchObject(_)) => return Some(Vec::new()),
        Err(e) => {
            warnings.push(format!("RODC-Kennwortreplikation nicht lesbar: {e}"));
            return None;
        }
    };
    let mut out = Vec::new();
    for mut e in entries {
        let ranged = match e.take_ranged(parse::ATTR_REVEALED_USERS) {
            Ok(Some(first)) => complete_range(dir, &e.dn, parse::ATTR_REVEALED_USERS, first)
                .map(|all| e.set(parse::ATTR_REVEALED_USERS, all)),
            Ok(None) => Ok(()),
            Err(err) => Err(err),
        };
        if let Err(err) = ranged {
            warnings.push(format!("RODC {}: msDS-RevealedUsers unvollständig: {err}", e.dn));
        }
        match parse::parse_rodc(&e) {
            Ok(r) => out.push(r),
            Err(err) => warnings.push(format!("RODC übersprungen: {err}")),
        }
    }
    Some(out)
}

/// One-level search with owner + DACL; a missing container is an empty list.
fn onelevel_with_sd<D: Directory + ?Sized>(
    dir: &mut D,
    base: &str,
    filter: &str,
    attrs: &[&str],
) -> Result<Vec<RawEntry>> {
    let req = SearchRequest::new(base, Scope::OneLevel, filter, attrs).with_sd_flags(sd_flags::OWNER_AND_DACL);
    match dir.search(&req) {
        Err(AdqError::NoSuchObject(_)) => Ok(Vec::new()),
        r => r,
    }
}

/// Forest-wide dSHeuristics string; None if unset (all defaults).
fn ds_heuristics<D: Directory + ?Sized>(dir: &mut D, config_nc: &str) -> Result<Option<String>> {
    let dn = format!("CN=Directory Service,CN=Windows NT,CN=Services,{config_nc}");
    match base_entry(dir, &dn, &["dSHeuristics"])? {
        Some(e) => Ok(e.first_str("dSHeuristics")?.map(str::to_owned)),
        None => Ok(None),
    }
}

/// (legacy LAPS schema present, Windows LAPS schema present)
fn laps_schema<D: Directory + ?Sized>(dir: &mut D, schema_nc: &str) -> Result<(bool, bool)> {
    let filter = format!(
        "(|(lDAPDisplayName={})(lDAPDisplayName={}))",
        parse::ATTR_LEGACY_LAPS,
        parse::ATTR_WINDOWS_LAPS
    );
    let entries = dir.search(&SearchRequest::new(
        schema_nc,
        Scope::OneLevel,
        &filter,
        &["lDAPDisplayName"],
    ))?;
    let mut names = Vec::new();
    for e in &entries {
        if let Some(n) = e.first_str("lDAPDisplayName")? {
            names.push(n.to_ascii_lowercase());
        }
    }
    let has = |n: &str| names.iter().any(|x| *x == n.to_ascii_lowercase());
    Ok((has(parse::ATTR_LEGACY_LAPS), has(parse::ATTR_WINDOWS_LAPS)))
}

#[cfg(test)]
mod tests {
    use super::parse::fixtures::*;
    use super::*;
    use crate::model::flags::uac;

    /// In-memory directory. Entries are matched by base (case-insensitive),
    /// scope and optionally filter. Base searches for "attr;range=…" return the
    /// stored base entry. All requests are recorded.
    #[derive(Default)]
    struct FakeDirectory {
        data: Vec<(String, Scope, Option<String>, Vec<RawEntry>)>,
        denied: Vec<String>,
        requests: Vec<SearchRequest>,
    }

    impl FakeDirectory {
        fn add(&mut self, base: &str, scope: Scope, filter: Option<&str>, entries: Vec<RawEntry>) {
            self.data.push((
                base.to_ascii_lowercase(),
                scope,
                filter.map(str::to_owned),
                entries,
            ));
        }
    }

    impl Directory for FakeDirectory {
        fn search(&mut self, req: &SearchRequest) -> Result<Vec<RawEntry>> {
            self.requests.push(req.clone());
            let base = req.base.to_ascii_lowercase();
            if self.denied.contains(&base) {
                return Err(AdqError::AccessDenied(req.base.clone()));
            }
            self.data
                .iter()
                .find(|(b, s, f, _)| {
                    *b == base && *s == req.scope && f.as_ref().is_none_or(|f| *f == req.filter)
                })
                .map(|(_, _, _, e)| e.clone())
                .ok_or_else(|| AdqError::NoSuchObject(req.base.clone()))
        }
    }

    fn root() -> RootDse {
        RootDse::from_entry(&crate::ldap::rootdse::tests::fixture()).unwrap()
    }

    fn meta() -> CollectMeta {
        CollectMeta {
            server: "dc01.corp.example".into(),
            collected_as: "u:CORP\\auditor".into(),
            collected_at: 1_765_965_600,
        }
    }

    fn base_fake() -> FakeDirectory {
        let mut d = FakeDirectory::default();
        d.add("DC=corp,DC=example", Scope::Base, None, vec![domain()]);
        d.add(
            "CN=Partitions,CN=Configuration,DC=corp,DC=example",
            Scope::OneLevel,
            None,
            vec![RawEntry::new("CN=CORP,CN=Partitions").with("nETBIOSName", &["CORP"])],
        );
        d.add(
            "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,DC=corp,DC=example",
            Scope::Base,
            None,
            vec![RawEntry::new("CN=Recycle Bin Feature").with(
                "msDS-EnabledFeatureBL",
                &["CN=Partitions,CN=Configuration,DC=corp,DC=example"],
            )],
        );
        d.add(
            "CN=Schema,CN=Configuration,DC=corp,DC=example",
            Scope::OneLevel,
            None,
            vec![RawEntry::new("CN=ms-LAPS-Password-Expiration-Time")
                .with("lDAPDisplayName", &["msLAPS-PasswordExpirationTime"])],
        );
        d
    }

    #[test]
    fn full_collection_with_range_retrieval() {
        let mut d = base_fake();
        d.add(
            "DC=corp,DC=example",
            Scope::Subtree,
            Some(parse::ACCOUNT_FILTER),
            vec![
                user("Administrator", 500, uac::NORMAL_ACCOUNT),
                computer("WS01", 1104, uac::WORKSTATION_TRUST_ACCOUNT),
                // Broken entry: must become a warning, not abort the run.
                RawEntry::new("CN=broken,DC=corp,DC=example").with("sAMAccountName", &["broken"]),
            ],
        );
        let big_dn = "CN=Big,CN=Users,DC=corp,DC=example";
        let mut big = group("Big", &format!("{DOMAIN_SID}-1200"), &[]);
        big.set("member", vec![]);
        let big = big.with("member;range=0-1499", &["CN=m1", "CN=m2"]);
        d.add(
            "DC=corp,DC=example",
            Scope::Subtree,
            Some(GROUP_FILTER),
            vec![big],
        );
        d.add(
            big_dn,
            Scope::Base,
            None,
            vec![RawEntry::new(big_dn).with("member;range=1500-*", &["CN=m3"])],
        );

        let mut log = Vec::new();
        let snap = collect(&mut d, &root(), meta(), &mut |m| log.push(m.to_owned())).unwrap();

        assert_eq!(snap.domain.dns_name, "corp.example");
        assert_eq!(snap.domain.netbios_name.as_deref(), Some("CORP"));
        assert_eq!(snap.domain.sid.to_string(), DOMAIN_SID);
        assert_eq!(snap.domain.machine_account_quota, Some(10));
        assert_eq!(snap.forest.recycle_bin_enabled, Some(true));
        assert!(snap.forest.windows_laps_schema);
        assert!(!snap.forest.legacy_laps_schema);
        assert_eq!(snap.accounts.len(), 2);
        assert_eq!(snap.groups.len(), 1);
        assert_eq!(snap.groups[0].members, vec!["CN=m1", "CN=m2", "CN=m3"]);
        assert!(snap.warnings.iter().any(|w| w.contains("Konto übersprungen")));
        assert!(snap.warnings.iter().any(|w| w.contains("Keine FGPP")));
        assert!(snap.is_forest_root());
        assert!(!log.is_empty());

        // Only the Windows LAPS attribute is requested: only it exists in the schema.
        let acc = d
            .requests
            .iter()
            .find(|r| r.filter == parse::ACCOUNT_FILTER)
            .unwrap();
        assert!(acc.attrs.iter().any(|a| a == parse::ATTR_WINDOWS_LAPS));
        assert!(!acc.attrs.iter().any(|a| a == parse::ATTR_LEGACY_LAPS));
        // Range follow-up was a base search for member;range=1500-*.
        assert!(d
            .requests
            .iter()
            .any(|r| r.base == big_dn && r.attrs == vec!["member;range=1500-*"]));
    }

    #[test]
    fn rodcs_collected_with_range_retrieval() {
        let mut d = base_fake();
        let rodc_dn = "CN=RODC01,CN=Computers,DC=corp,DC=example";
        d.add(
            "DC=corp,DC=example",
            Scope::Subtree,
            Some(parse::RODC_FILTER),
            vec![computer("RODC01", 1105, uac::PARTIAL_SECRETS_ACCOUNT)
                .with("msDS-RevealedUsers;range=0-1499", &["B:8:00000001:CN=a,DC=corp,DC=example"])],
        );
        d.add(
            rodc_dn,
            Scope::Base,
            None,
            vec![RawEntry::new(rodc_dn)
                .with("msDS-RevealedUsers;range=1500-*", &["B:8:00000001:CN=b,DC=corp,DC=example"])],
        );
        d.add("DC=corp,DC=example", Scope::Subtree, None, vec![]);
        let snap = collect(&mut d, &root(), meta(), &mut |_| {}).unwrap();
        let r = &snap.rodcs.unwrap()[0];
        assert_eq!(r.revealed, vec!["CN=a,DC=corp,DC=example", "CN=b,DC=corp,DC=example"]);
    }

    #[test]
    fn no_rodc_search_result_gives_empty_list() {
        let mut d = base_fake();
        d.add("DC=corp,DC=example", Scope::Subtree, None, vec![]);
        let snap = collect(&mut d, &root(), meta(), &mut |_| {}).unwrap();
        assert_eq!(snap.rodcs, Some(vec![]));
        assert!(!snap.warnings.iter().any(|w| w.contains("RODC")));
    }

    #[test]
    fn denied_rodc_search_becomes_warning() {
        let mut d = FakeDirectory::default();
        d.denied.push("dc=corp,dc=example".into());
        let mut w = Vec::new();
        assert_eq!(collect_rodcs(&mut d, "DC=corp,DC=example", &mut w), None);
        assert!(w[0].starts_with("RODC-Kennwortreplikation nicht lesbar"));
    }

    #[test]
    fn security_descriptors_are_attached() {
        let mut d = base_fake();
        let admin = user("Administrator", 500, uac::NORMAL_ACCOUNT);
        let admin_dn = admin.dn.clone();
        d.add("DC=corp,DC=example", Scope::Subtree, Some(parse::ACCOUNT_FILTER), vec![admin]);
        d.add("DC=corp,DC=example", Scope::Subtree, Some(GROUP_FILTER), vec![]);
        d.add(
            "CN=AdminSDHolder,CN=System,DC=corp,DC=example",
            Scope::Base,
            None,
            vec![RawEntry::new("CN=AdminSDHolder").with_bin(ATTR_SD, vec![1, 2])],
        );
        // Bulk SD query (any other subtree filter); DN case differs on purpose.
        d.add(
            "DC=corp,DC=example",
            Scope::Subtree,
            None,
            vec![RawEntry::new(&admin_dn.to_uppercase()).with_bin(ATTR_SD, vec![3, 4])],
        );
        let snap = collect(&mut d, &root(), meta(), &mut |_| {}).unwrap();
        assert_eq!(snap.domain.admin_sd_holder_sd, Some(Bytes(vec![1, 2])));
        assert_eq!(snap.accounts[0].security_descriptor, Some(Bytes(vec![3, 4])));
        // Domain root entry of the fake has no SD: warning, not error.
        assert_eq!(snap.domain.security_descriptor, None);
        assert!(snap.warnings.iter().any(|w| w.contains("Security Descriptor von DC=corp")));
        let bulk = d.requests.iter().find(|r| r.filter.contains("adminCount=1")).unwrap();
        assert_eq!(bulk.sd_flags, Some(sd_flags::OWNER_AND_DACL));
        assert!(bulk.filter.contains("(objectSid=\\01\\05\\00"));
    }

    #[test]
    fn denied_optional_parts_become_warnings() {
        let mut d = base_fake();
        d.add("DC=corp,DC=example", Scope::Subtree, None, vec![]);
        d.denied.push("cn=system,dc=corp,dc=example".into());
        let snap = collect(&mut d, &root(), meta(), &mut |_| {}).unwrap();
        assert!(snap.warnings.iter().any(|w| w.starts_with("Trusts nicht lesbar")));
        assert!(snap.trusts.is_empty());
        assert!(snap.foreign_principals.is_empty());
    }

    #[test]
    fn forest_root_groups_from_global_catalog() {
        let mut d = base_fake();
        d.add("DC=corp,DC=example", Scope::Subtree, None, vec![]);
        let mut snap = collect(&mut d, &root(), meta(), &mut |_| {}).unwrap();
        snap.forest.root_domain_dn = "DC=root,DC=example".into();

        let root_sid = "S-1-5-21-7-8-9";
        let mut gc = FakeDirectory::default();
        gc.add(
            "DC=root,DC=example",
            Scope::Base,
            None,
            vec![RawEntry::new("DC=root,DC=example").with_bin("objectSid", sid_bytes(root_sid))],
        );
        gc.add(
            "DC=root,DC=example",
            Scope::Subtree,
            None,
            vec![group(
                "Enterprise Admins",
                &format!("{root_sid}-519"),
                &["CN=Administrator,CN=Users,DC=root,DC=example"],
            )],
        );
        add_forest_root_groups(&mut gc, &mut snap).unwrap();

        assert_eq!(snap.forest.root_domain_sid.as_ref().map(ToString::to_string).as_deref(), Some(root_sid));
        assert!(snap.groups.iter().any(|g| g.sid.to_string() == format!("{root_sid}-519")));
        let q = gc.requests.iter().find(|r| r.scope == Scope::Subtree).unwrap();
        assert!(q.filter.starts_with("(|(objectSid=\\01\\05\\00"));
    }

    #[test]
    fn pki_collection() {
        let pks = "CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example";
        let mut d = base_fake();
        d.add("DC=corp,DC=example", Scope::Subtree, None, vec![]);
        // Without a CA: empty Pki, templates are not queried.
        let snap = collect(&mut d, &root(), meta(), &mut |_| {}).unwrap();
        assert_eq!(snap.pki.as_ref().map(|p| p.authorities.len()), Some(0));

        d.add(
            &format!("CN=Enrollment Services,{pks}"),
            Scope::OneLevel,
            None,
            vec![RawEntry::new("CN=CORP-CA")
                .with("cn", &["CORP-CA"])
                .with("certificateTemplates", &["User", "WebServer"])
                .with_bin(ATTR_SD, vec![9])],
        );
        d.add(
            &format!("CN=Certificate Templates,{pks}"),
            Scope::OneLevel,
            None,
            vec![RawEntry::new("CN=WebServer")
                .with("cn", &["WebServer"])
                .with("msPKI-Template-Schema-Version", &["1"])
                .with("msPKI-Certificate-Name-Flag", &["1"])
                // Negative int32 as AD returns it for high bits.
                .with("msPKI-Enrollment-Flag", &["-2147483648"])
                .with("pKIExtendedKeyUsage", &["1.3.6.1.5.5.7.3.1"])
                .with("msPKI-Certificate-Policy", &["1.2.3.4"])],
        );
        d.add(
            &format!("CN=OID,{pks}"),
            Scope::OneLevel,
            None,
            vec![RawEntry::new("CN=1.ABC")
                .with("msPKI-Cert-Template-OID", &["1.2.3.4"])
                .with("msDS-OIDToGroupLink", &["CN=Linked,CN=Users,DC=corp,DC=example"])],
        );
        let der = x509::fixture::rsa_cert("Root", "Root", 1024, &[1, 0, 1], &x509::fixture::SHA1_RSA, "301231235959Z");
        d.add(
            &format!("CN=AIA,{pks}"),
            Scope::OneLevel,
            None,
            vec![
                RawEntry::new("CN=Root,CN=AIA").with("cn", &["Root"]).with_bin("cACertificate", der.clone()),
                RawEntry::new("CN=Dup,CN=AIA").with_bin("cACertificate", der),
                RawEntry::new("CN=Bad,CN=AIA").with_bin("cACertificate", vec![1, 2]),
            ],
        );
        let snap = collect(&mut d, &root(), meta(), &mut |_| {}).unwrap();
        let pki = snap.pki.unwrap();
        let certs = pki.ca_certs.as_deref().unwrap();
        assert_eq!(certs.len(), 1, "Duplikat und Müll werden übersprungen");
        assert_eq!((certs[0].key_bits, certs[0].is_root, certs[0].sig_hash.as_str()), (1024, true, "SHA-1"));
        assert!(snap.warnings.iter().any(|w| w.contains("CN=Bad,CN=AIA")));
        assert_eq!(pki.templates[0].issuance_policies, vec!["1.2.3.4"]);
        let links = pki.oid_group_links.as_deref().unwrap();
        assert_eq!(links[0].group_dn, "CN=Linked,CN=Users,DC=corp,DC=example");
        assert_eq!(pki.authorities[0].templates, vec!["User", "WebServer"]);
        assert_eq!(pki.authorities[0].security_descriptor, Some(Bytes(vec![9])));
        let t = &pki.templates[0];
        assert_eq!(t.schema_version, Some(1));
        assert!(t.enrollee_supplies_subject());
        assert_eq!(t.enrollment_flag, 0x8000_0000);
        assert!(!t.client_auth());
        let q = d.requests.iter().find(|r| r.base.starts_with("CN=Certificate Templates")).unwrap();
        assert_eq!(q.sd_flags, Some(sd_flags::OWNER_AND_DACL));
    }

    #[test]
    fn missing_domain_object_is_fatal() {
        let mut d = FakeDirectory::default();
        assert!(collect(&mut d, &root(), meta(), &mut |_| {}).is_err());
    }
}
