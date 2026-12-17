//! Windows security identifier (MS-DTYP 2.4.2).
//!
//! Binary layout: Revision(1) SubAuthorityCount(1) IdentifierAuthority(6, big endian)
//! SubAuthority[n](4 each, little endian).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

const MAX_SUB_AUTHORITIES: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid {
    revision: u8,
    authority: u64,
    sub_authorities: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SidError {
    #[error("SID zu kurz ({0} Bytes)")]
    TooShort(usize),
    #[error("SID hat {0} Subauthorities (max. 15)")]
    TooManySubAuthorities(usize),
    #[error("ungültige SID-Zeichenkette: {0}")]
    InvalidString(String),
}

impl Sid {
    pub fn new(authority: u64, sub_authorities: &[u32]) -> Self {
        Self {
            revision: 1,
            authority,
            sub_authorities: sub_authorities.to_vec(),
        }
    }

    /// Parses a SID from the start of `b`. Trailing bytes are ignored, which is
    /// what ACE parsing needs. Use [`Sid::byte_len`] to advance.
    pub fn from_bytes(b: &[u8]) -> Result<Self, SidError> {
        let (Some(&revision), Some(&count)) = (b.first(), b.get(1)) else {
            return Err(SidError::TooShort(b.len()));
        };
        let count = usize::from(count);
        if count > MAX_SUB_AUTHORITIES {
            return Err(SidError::TooManySubAuthorities(count));
        }
        let needed = 8 + 4 * count;
        let Some(body) = b.get(..needed) else {
            return Err(SidError::TooShort(b.len()));
        };
        let mut auth = [0u8; 8];
        auth[2..].copy_from_slice(&body[2..8]);
        let authority = u64::from_be_bytes(auth);
        let sub_authorities = body[8..]
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Ok(Self {
            revision,
            authority,
            sub_authorities,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_len());
        out.push(self.revision);
        // Count is bounded by MAX_SUB_AUTHORITIES in every parse path.
        out.push(u8::try_from(self.sub_authorities.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&self.authority.to_be_bytes()[2..]);
        for s in &self.sub_authorities {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    pub fn byte_len(&self) -> usize {
        8 + 4 * self.sub_authorities.len()
    }

    /// Last sub-authority (the RID for domain principals).
    pub fn rid(&self) -> Option<u32> {
        self.sub_authorities.last().copied()
    }

    /// SID without the last sub-authority.
    pub fn parent(&self) -> Option<Sid> {
        let (_, rest) = self.sub_authorities.split_last()?;
        Some(Self {
            revision: self.revision,
            authority: self.authority,
            sub_authorities: rest.to_vec(),
        })
    }

    /// Appends a RID (e.g. domain SID + 512 = Domain Admins).
    pub fn with_rid(&self, rid: u32) -> Sid {
        let mut s = self.clone();
        s.sub_authorities.push(rid);
        s
    }

    /// True if `self` is `domain` + exactly one RID.
    pub fn is_in_domain(&self, domain: &Sid) -> bool {
        self.parent().as_ref() == Some(domain)
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S-{}-", self.revision)?;
        // MS-DTYP: authority >= 2^32 is printed as hex.
        if self.authority >= 1 << 32 {
            write!(f, "0x{:012X}", self.authority)?;
        } else {
            write!(f, "{}", self.authority)?;
        }
        for s in &self.sub_authorities {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

impl FromStr for Sid {
    type Err = SidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || SidError::InvalidString(s.to_owned());
        let mut parts = s.split('-');
        if !parts.next().is_some_and(|p| p.eq_ignore_ascii_case("S")) {
            return Err(bad());
        }
        let revision: u8 = parts.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
        let auth_str = parts.next().ok_or_else(bad)?;
        let authority = match auth_str
            .strip_prefix("0x")
            .or_else(|| auth_str.strip_prefix("0X"))
        {
            Some(hex) => u64::from_str_radix(hex, 16).map_err(|_| bad())?,
            None => auth_str.parse().map_err(|_| bad())?,
        };
        if authority >= 1 << 48 {
            return Err(bad());
        }
        let sub_authorities = parts
            .map(|p| p.parse::<u32>().map_err(|_| bad()))
            .collect::<Result<Vec<_>, _>>()?;
        if sub_authorities.len() > MAX_SUB_AUTHORITIES {
            return Err(SidError::TooManySubAuthorities(sub_authorities.len()));
        }
        Ok(Self {
            revision,
            authority,
            sub_authorities,
        })
    }
}

impl Serialize for Sid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Well-known RIDs and SIDs (MS-DTYP 2.4.2.4).
pub mod well_known {
    use super::Sid;

    pub const RID_ADMINISTRATOR: u32 = 500;
    pub const RID_GUEST: u32 = 501;
    pub const RID_KRBTGT: u32 = 502;
    pub const RID_DOMAIN_ADMINS: u32 = 512;
    pub const RID_DOMAIN_USERS: u32 = 513;
    pub const RID_DOMAIN_GUESTS: u32 = 514;
    pub const RID_DOMAIN_COMPUTERS: u32 = 515;
    pub const RID_DOMAIN_CONTROLLERS: u32 = 516;
    pub const RID_CERT_PUBLISHERS: u32 = 517;
    pub const RID_SCHEMA_ADMINS: u32 = 518;
    pub const RID_ENTERPRISE_ADMINS: u32 = 519;
    pub const RID_GROUP_POLICY_CREATOR_OWNERS: u32 = 520;
    pub const RID_READONLY_DOMAIN_CONTROLLERS: u32 = 521;
    pub const RID_CLONEABLE_CONTROLLERS: u32 = 522;
    pub const RID_PROTECTED_USERS: u32 = 525;
    pub const RID_KEY_ADMINS: u32 = 526;
    pub const RID_ENTERPRISE_KEY_ADMINS: u32 = 527;
    pub const RID_ENTERPRISE_READONLY_DCS: u32 = 498;

    pub const BUILTIN_ADMINISTRATORS: u32 = 544;
    pub const BUILTIN_USERS: u32 = 545;
    pub const BUILTIN_ACCOUNT_OPERATORS: u32 = 548;
    pub const BUILTIN_SERVER_OPERATORS: u32 = 549;
    pub const BUILTIN_PRINT_OPERATORS: u32 = 550;
    pub const BUILTIN_BACKUP_OPERATORS: u32 = 551;
    pub const BUILTIN_PRE_WIN2K: u32 = 554;

    /// S-1-5-32-<rid>
    pub fn builtin(rid: u32) -> Sid {
        Sid::new(5, &[32, rid])
    }
    /// S-1-5-18 Local System
    pub fn local_system() -> Sid {
        Sid::new(5, &[18])
    }
    /// S-1-5-9 Enterprise Domain Controllers
    pub fn enterprise_dcs() -> Sid {
        Sid::new(5, &[9])
    }
    /// S-1-5-11 Authenticated Users
    pub fn authenticated_users() -> Sid {
        Sid::new(5, &[11])
    }
    /// S-1-1-0 Everyone
    pub fn everyone() -> Sid {
        Sid::new(1, &[0])
    }
    /// S-1-3-0 Creator Owner
    pub fn creator_owner() -> Sid {
        Sid::new(3, &[0])
    }
    /// S-1-5-10 Principal Self
    pub fn principal_self() -> Sid {
        Sid::new(5, &[10])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_builtin_admins_bytes() {
        let b = [
            0x01, 0x02, 0, 0, 0, 0, 0, 0x05, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0,
        ];
        let sid = Sid::from_bytes(&b).unwrap();
        assert_eq!(sid.to_string(), "S-1-5-32-544");
        assert_eq!(sid.rid(), Some(544));
        assert_eq!(sid.to_bytes(), b);
        assert_eq!(sid, well_known::builtin(544));
    }

    #[test]
    fn string_roundtrip_domain_sid() {
        let s = "S-1-5-21-1004336348-1177238915-682003330-512";
        let sid: Sid = s.parse().unwrap();
        assert_eq!(sid.to_string(), s);
        let back = Sid::from_bytes(&sid.to_bytes()).unwrap();
        assert_eq!(back, sid);
        let dom: Sid = "S-1-5-21-1004336348-1177238915-682003330".parse().unwrap();
        assert!(sid.is_in_domain(&dom));
        assert_eq!(dom.with_rid(512), sid);
        assert_eq!(sid.parent(), Some(dom));
    }

    #[test]
    fn trailing_bytes_ignored() {
        let mut b = well_known::local_system().to_bytes();
        let len = b.len();
        b.extend_from_slice(&[0xAA, 0xBB]);
        let sid = Sid::from_bytes(&b).unwrap();
        assert_eq!(sid.byte_len(), len);
        assert_eq!(sid.to_string(), "S-1-5-18");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Sid::from_bytes(&[1]).is_err());
        assert!(Sid::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 5, 1, 0]).is_err());
        assert!(Sid::from_bytes(&[1, 16, 0, 0, 0, 0, 0, 5]).is_err());
        assert!("X-1-5-18".parse::<Sid>().is_err());
        assert!("S-1-5-abc".parse::<Sid>().is_err());
        assert!("S-1".parse::<Sid>().is_err());
    }

    #[test]
    fn large_authority_is_hex() {
        let sid = Sid::new(0x0000_1000_0000_0000, &[1]);
        assert_eq!(sid.to_string(), "S-1-0x100000000000-1");
        assert_eq!(sid.to_string().parse::<Sid>().unwrap(), sid);
    }

    #[test]
    fn serde_as_string() {
        let sid = well_known::builtin(551);
        let json = serde_json::to_string(&sid).unwrap();
        assert_eq!(json, "\"S-1-5-32-551\"");
        let back: Sid = serde_json::from_str(&json).unwrap();
        assert_eq!(back, sid);
    }
}
