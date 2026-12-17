//! Library-independent search result entry.
//!
//! Attribute names are stored lowercase (LDAP names are case-insensitive).
//! All values are kept as bytes: ldap3 puts values that happen to be valid
//! UTF-8 into `attrs` even for binary attributes (e.g. some objectSid values),
//! so we merge both maps and decide per attribute how to interpret them.

use std::collections::BTreeMap;

use crate::error::{AdqError, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawEntry {
    pub dn: String,
    attrs: BTreeMap<String, Vec<Vec<u8>>>,
}

/// One chunk of a ranged attribute ("member;range=0-1499").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangedChunk {
    pub start: u32,
    /// None for the last chunk ("…-*").
    pub end: Option<u32>,
    pub values: Vec<Vec<u8>>,
}

impl RawEntry {
    pub fn new(dn: &str) -> Self {
        Self {
            dn: dn.to_owned(),
            attrs: BTreeMap::new(),
        }
    }

    /// Appends values to an attribute.
    pub fn insert(&mut self, name: &str, values: Vec<Vec<u8>>) {
        self.attrs
            .entry(name.to_ascii_lowercase())
            .or_default()
            .extend(values);
    }

    /// Replaces an attribute's values.
    pub fn set(&mut self, name: &str, values: Vec<Vec<u8>>) {
        self.attrs.insert(name.to_ascii_lowercase(), values);
    }

    /// Builder for tests and fixtures.
    pub fn with(mut self, name: &str, values: &[&str]) -> Self {
        self.insert(name, values.iter().map(|v| v.as_bytes().to_vec()).collect());
        self
    }

    /// Builder for binary values.
    pub fn with_bin(mut self, name: &str, value: Vec<u8>) -> Self {
        self.insert(name, vec![value]);
        self
    }

    pub fn values(&self, name: &str) -> &[Vec<u8>] {
        self.attrs
            .get(&name.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn has(&self, name: &str) -> bool {
        !self.values(name).is_empty()
    }

    pub fn first_bytes(&self, name: &str) -> Option<&[u8]> {
        self.values(name).first().map(Vec::as_slice)
    }

    /// First value as UTF-8 text; error if not valid UTF-8.
    pub fn first_str(&self, name: &str) -> Result<Option<&str>> {
        self.first_bytes(name)
            .map(|b| {
                std::str::from_utf8(b).map_err(|_| AdqError::invalid(&self.dn, name, "kein UTF-8"))
            })
            .transpose()
    }

    /// All values as UTF-8 text.
    pub fn strs(&self, name: &str) -> Result<Vec<String>> {
        self.values(name)
            .iter()
            .map(|b| {
                String::from_utf8(b.clone())
                    .map_err(|_| AdqError::invalid(&self.dn, name, "kein UTF-8"))
            })
            .collect()
    }

    /// First value parsed as signed integer (AD returns integers as decimal text).
    pub fn first_i64(&self, name: &str) -> Result<Option<i64>> {
        self.first_str(name)?
            .map(|s| {
                s.trim()
                    .parse::<i64>()
                    .map_err(|_| AdqError::invalid(&self.dn, name, format!("keine Zahl: {s}")))
            })
            .transpose()
    }

    /// 32-bit flag attributes (userAccountControl, groupType, ...). Negative
    /// values (e.g. groupType -2147483646) are reinterpreted as unsigned bits.
    pub fn first_u32_bits(&self, name: &str) -> Result<Option<u32>> {
        self.first_i64(name)?
            .map(|v| {
                if let Ok(u) = u32::try_from(v) {
                    Ok(u)
                } else if let Ok(i) = i32::try_from(v) {
                    Ok(u32::from_ne_bytes(i.to_ne_bytes()))
                } else {
                    Err(AdqError::invalid(&self.dn, name, format!("außerhalb 32 Bit: {v}")))
                }
            })
            .transpose()
    }

    /// Non-negative counter attributes (minPwdLength, ...).
    pub fn first_u32(&self, name: &str) -> Result<Option<u32>> {
        self.first_i64(name)?
            .map(|v| {
                u32::try_from(v)
                    .map_err(|_| AdqError::invalid(&self.dn, name, format!("ungültig: {v}")))
            })
            .transpose()
    }

    /// "TRUE"/"FALSE" (LDAP Boolean syntax).
    pub fn first_bool(&self, name: &str) -> Result<Option<bool>> {
        self.first_str(name)?
            .map(|s| {
                if s.eq_ignore_ascii_case("TRUE") {
                    Ok(true)
                } else if s.eq_ignore_ascii_case("FALSE") {
                    Ok(false)
                } else {
                    Err(AdqError::invalid(&self.dn, name, format!("kein Boolean: {s}")))
                }
            })
            .transpose()
    }

    /// Removes and returns a ranged chunk of `attr`, if the server sent one.
    pub fn take_ranged(&mut self, attr: &str) -> Result<Option<RangedChunk>> {
        let prefix = format!("{};range=", attr.to_ascii_lowercase());
        let Some(key) = self.attrs.keys().find(|k| k.starts_with(&prefix)).cloned() else {
            return Ok(None);
        };
        let values = self.attrs.remove(&key).unwrap_or_default();
        let spec = &key[prefix.len()..];
        let bad = || AdqError::invalid(&self.dn, &key, "ungültige Range-Angabe");
        let (start, end) = spec.split_once('-').ok_or_else(bad)?;
        let start = start.parse::<u32>().map_err(|_| bad())?;
        let end = match end {
            "*" => None,
            e => Some(e.parse::<u32>().map_err(|_| bad())?),
        };
        Ok(Some(RangedChunk { start, end, values }))
    }
}

impl From<ldap3::SearchEntry> for RawEntry {
    fn from(se: ldap3::SearchEntry) -> Self {
        let mut e = RawEntry::new(&se.dn);
        for (k, vals) in se.attrs {
            e.insert(&k, vals.into_iter().map(String::into_bytes).collect());
        }
        for (k, vals) in se.bin_attrs {
            e.insert(&k, vals);
        }
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_insensitive_access() {
        let e = RawEntry::new("CN=x").with("sAMAccountName", &["jdoe"]);
        assert_eq!(e.first_str("samaccountname").unwrap(), Some("jdoe"));
        assert_eq!(e.first_str("SAMACCOUNTNAME").unwrap(), Some("jdoe"));
        assert!(!e.has("cn"));
    }

    #[test]
    fn numbers_and_bits() {
        let e = RawEntry::new("CN=g")
            .with("groupType", &["-2147483646"])
            .with("userAccountControl", &["66048"])
            .with("bad", &["x1"]);
        assert_eq!(e.first_u32_bits("groupType").unwrap(), Some(0x8000_0002));
        assert_eq!(e.first_u32_bits("userAccountControl").unwrap(), Some(66048));
        assert!(e.first_i64("bad").is_err());
        assert_eq!(e.first_i64("missing").unwrap(), None);
    }

    #[test]
    fn booleans() {
        let e = RawEntry::new("CN=p")
            .with("a", &["TRUE"])
            .with("b", &["FALSE"])
            .with("c", &["yes"]);
        assert_eq!(e.first_bool("a").unwrap(), Some(true));
        assert_eq!(e.first_bool("b").unwrap(), Some(false));
        assert!(e.first_bool("c").is_err());
    }

    #[test]
    fn ranged_attribute() {
        let mut e = RawEntry::new("CN=big").with("member;range=0-1499", &["CN=a", "CN=b"]);
        let r = e.take_ranged("member").unwrap().unwrap();
        assert_eq!(r.start, 0);
        assert_eq!(r.end, Some(1499));
        assert_eq!(r.values.len(), 2);
        assert!(e.take_ranged("member").unwrap().is_none());

        let mut last = RawEntry::new("CN=big").with("Member;Range=1500-*", &["CN=c"]);
        let r = last.take_ranged("member").unwrap().unwrap();
        assert_eq!((r.start, r.end), (1500, None));

        let mut broken = RawEntry::new("CN=big").with("member;range=abc", &["CN=c"]);
        assert!(broken.take_ranged("member").is_err());
    }

    #[test]
    fn invalid_utf8() {
        let e = RawEntry::new("CN=x").with_bin("objectSid", vec![0xff, 0xfe]);
        assert!(e.first_str("objectSid").is_err());
        assert_eq!(e.first_bytes("objectSid"), Some(&[0xff, 0xfe][..]));
    }
}
