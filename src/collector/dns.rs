//! DNS zones (dnsZone objects) with allow-update setting and security descriptor.

use super::{ATTR_SD, Directory, RawEntry, Scope, SearchRequest, sd_flags};
use crate::error::{AdqError, Result};
use crate::model::{Bytes, DnsZone, DnsZones};

const ATTRS: &[&str] = &["dc", "name", "dNSProperty", ATTR_SD];
/// MS-DNSP 2.3.2.1.1: DSPROPERTY_ZONE_ALLOW_UPDATE.
const PROP_ALLOW_UPDATE: u32 = 2;

/// Value of DSPROPERTY_ZONE_ALLOW_UPDATE from the multi-valued dNSProperty
/// (MS-DNSP 2.3.2.1: DataLength, NameLength, Flag, Version, Id – 4 bytes each,
/// then Data). None = property absent (default applies) or malformed.
pub fn allow_update(values: &[Vec<u8>]) -> Option<u8> {
    values.iter().find_map(|v| {
        let le = |at: usize| v.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        (le(16)? == PROP_ALLOW_UPDATE && le(0)? >= 1).then(|| v.get(20).copied()).flatten()
    })
}

pub fn parse_zone(e: &RawEntry) -> Result<DnsZone> {
    // dnsZone names live in `dc` (or `name`); the first RDN value is the fallback.
    let name = match e.first_str("dc")?.or(e.first_str("name")?) {
        Some(n) => n.to_owned(),
        None => e
            .dn
            .split(',')
            .next()
            .and_then(|rdn| rdn.split_once('='))
            .map(|(_, v)| v.to_owned())
            .ok_or_else(|| AdqError::missing(&e.dn, "dc"))?,
    };
    Ok(DnsZone {
        name,
        dn: e.dn.clone(),
        allow_update: allow_update(e.values("dNSProperty")),
        security_descriptor: e.first_bytes(ATTR_SD).map(|b| Bytes(b.to_vec())),
    })
}

/// Reads dnsZone objects of all given partitions. Missing partitions are
/// skipped silently (legacy/application partitions are optional); other
/// errors become warnings. None if no partition could be read at all.
pub fn collect<D: Directory + ?Sized>(dir: &mut D, bases: &[String], warnings: &mut Vec<String>) -> Option<DnsZones> {
    let mut out = DnsZones::default();
    let mut any = false;
    for base in bases {
        let req = SearchRequest::new(base, Scope::Subtree, "(objectClass=dnsZone)", ATTRS)
            .with_sd_flags(sd_flags::OWNER_AND_DACL);
        match dir.search(&req) {
            Ok(entries) => {
                any = true;
                for e in &entries {
                    match parse_zone(e) {
                        Ok(z) => out.zones.push(z),
                        Err(err) => warnings.push(format!("DNS-Zone übersprungen: {err}")),
                    }
                }
            }
            Err(AdqError::NoSuchObject(_)) => {}
            Err(e) => {
                out.unreadable_partitions += 1;
                warnings.push(format!("DNS-Zonen in {base} nicht lesbar: {e}"));
            }
        }
    }
    if !any {
        warnings.push("Keine DNS-Partition lesbar (DomainDnsZones, ForestDnsZones, MicrosoftDNS); DNS-Prüfungen entfallen.".into());
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prop(id: u32, data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_le_bytes().to_vec();
        v.extend([1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        v.extend(id.to_le_bytes());
        v.extend(data);
        v.push(0);
        v
    }

    #[test]
    fn parses_allow_update() {
        let vals = vec![prop(1, &[5]), prop(2, &[1])];
        assert_eq!(allow_update(&vals), Some(1));
        assert_eq!(allow_update(&[prop(2, &[2])]), Some(2));
        assert_eq!(allow_update(&[prop(2, &[])]), None);
        assert_eq!(allow_update(&[prop(1, &[1])]), None);
        assert_eq!(allow_update(&[vec![1, 2]]), None);
    }
}
