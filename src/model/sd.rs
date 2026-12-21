//! Parser for self-relative security descriptors (MS-DTYP 2.4.6) as returned
//! in nTSecurityDescriptor and msDS-AllowedToActOnBehalfOfOtherIdentity.
//!
//! Layout: Revision(1) Sbz1(1) Control(2) OffsetOwner(4) OffsetGroup(4)
//! OffsetSacl(4) OffsetDacl(4), all little endian, offsets relative to the start.
//! ACL (2.4.5): AclRevision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2), then ACEs.
//! ACE header (2.4.4.1): AceType(1) AceFlags(1) AceSize(2).

use std::fmt;

use super::sid::Sid;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SdError {
    #[error("Security Descriptor abgeschnitten ({0})")]
    Truncated(&'static str),
    #[error("unbekannte SD-Revision {0}")]
    BadRevision(u8),
    #[error("ungültige ACE-Größe {0}")]
    BadAceSize(u16),
    #[error("ungültige SID im Security Descriptor: {0}")]
    BadSid(String),
}

/// GUID in wire order (Data1..3 little endian, Data4 as is).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// Builds a GUID from its canonical fields, e.g.
    /// `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` = `(0x1131f6aa, 0x9c07, 0x11d1, [0xf7,0x9f,0x00,0xc0,0x4f,0xc2,0xdc,0xd2])`.
    pub const fn from_fields(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        let a = d1.to_le_bytes();
        let b = d2.to_le_bytes();
        let c = d3.to_le_bytes();
        Self([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4],
            d4[5], d4[6], d4[7],
        ])
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

/// Access mask bits for directory objects (MS-ADTS 5.1.3.2, MS-DTYP 2.4.3).
pub mod rights {
    pub const CREATE_CHILD: u32 = 0x0000_0001;
    pub const DELETE_CHILD: u32 = 0x0000_0002;
    pub const LIST_CHILDREN: u32 = 0x0000_0004;
    /// Validated write.
    pub const SELF: u32 = 0x0000_0008;
    pub const READ_PROP: u32 = 0x0000_0010;
    pub const WRITE_PROP: u32 = 0x0000_0020;
    pub const DELETE_TREE: u32 = 0x0000_0040;
    pub const LIST_OBJECT: u32 = 0x0000_0080;
    /// Extended right.
    pub const CONTROL_ACCESS: u32 = 0x0000_0100;
    pub const DELETE: u32 = 0x0001_0000;
    pub const READ_CONTROL: u32 = 0x0002_0000;
    pub const WRITE_DAC: u32 = 0x0004_0000;
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// GenericAll as AD stores it (all DS rights + standard rights).
    pub const FULL_CONTROL: u32 = 0x000F_01FF;
}

pub mod ace_flags {
    pub const OBJECT_INHERIT: u8 = 0x01;
    pub const CONTAINER_INHERIT: u8 = 0x02;
    pub const INHERIT_ONLY: u8 = 0x08;
    pub const INHERITED: u8 = 0x10;
}

pub mod ace_type {
    pub const ACCESS_ALLOWED: u8 = 0x00;
    pub const ACCESS_DENIED: u8 = 0x01;
    pub const ACCESS_ALLOWED_OBJECT: u8 = 0x05;
    pub const ACCESS_DENIED_OBJECT: u8 = 0x06;
}

const SE_DACL_PRESENT: u16 = 0x0004;
const ACE_OBJECT_TYPE_PRESENT: u32 = 0x1;
const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub ace_type: u8,
    pub flags: u8,
    pub mask: u32,
    pub object_type: Option<Guid>,
    pub inherited_object_type: Option<Guid>,
    /// None for ACE types this parser does not decode (callback, audit, …).
    pub sid: Option<Sid>,
}

impl Ace {
    /// Allow ACE that takes part in the access check on this object itself.
    /// The access check (MS-DTYP 2.5.3.2) skips INHERIT_ONLY ACEs and ignores
    /// InheritedObjectType; callback ACEs are not evaluated here.
    pub fn is_effective_allow(&self) -> bool {
        matches!(
            self.ace_type,
            ace_type::ACCESS_ALLOWED | ace_type::ACCESS_ALLOWED_OBJECT
        ) && self.flags & ace_flags::INHERIT_ONLY == 0
            && self.sid.is_some()
    }

    pub fn is_inherited(&self) -> bool {
        self.flags & ace_flags::INHERITED != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityDescriptor {
    pub control: u16,
    pub owner: Option<Sid>,
    pub group: Option<Sid>,
    /// None = no DACL in the data (not requested, or NULL DACL).
    pub dacl: Option<Vec<Ace>>,
}

fn u16_at(b: &[u8], at: usize, what: &'static str) -> Result<u16, SdError> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(SdError::Truncated(what))
}

fn u32_at(b: &[u8], at: usize, what: &'static str) -> Result<u32, SdError> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(SdError::Truncated(what))
}

fn offset(b: &[u8], at: usize, what: &'static str) -> Result<usize, SdError> {
    usize::try_from(u32_at(b, at, what)?).map_err(|_| SdError::Truncated(what))
}

fn sid_at(b: &[u8], at: usize) -> Result<Sid, SdError> {
    let rest = b.get(at..).ok_or(SdError::Truncated("SID"))?;
    Sid::from_bytes(rest).map_err(|e| SdError::BadSid(e.to_string()))
}

fn guid_at(b: &[u8], at: usize) -> Result<Guid, SdError> {
    let s = b.get(at..at + 16).ok_or(SdError::Truncated("GUID"))?;
    let mut g = [0u8; 16];
    g.copy_from_slice(s);
    Ok(Guid(g))
}

impl SecurityDescriptor {
    pub fn parse(b: &[u8]) -> Result<Self, SdError> {
        let revision = *b.first().ok_or(SdError::Truncated("Header"))?;
        if revision != 1 {
            return Err(SdError::BadRevision(revision));
        }
        let control = u16_at(b, 2, "Header")?;
        let off_owner = offset(b, 4, "Header")?;
        let off_group = offset(b, 8, "Header")?;
        let off_dacl = offset(b, 16, "Header")?;
        let owner = (off_owner != 0).then(|| sid_at(b, off_owner)).transpose()?;
        let group = (off_group != 0).then(|| sid_at(b, off_group)).transpose()?;
        let dacl = (control & SE_DACL_PRESENT != 0 && off_dacl != 0)
            .then(|| parse_acl(b, off_dacl))
            .transpose()?;
        Ok(Self {
            control,
            owner,
            group,
            dacl,
        })
    }

    /// SE_DACL_PRESENT without an ACL: NULL DACL, everyone has full access.
    /// (DACL absent because it was not returned → SE_DACL_PRESENT is unset.)
    pub fn has_null_dacl(&self) -> bool {
        self.control & SE_DACL_PRESENT != 0 && self.dacl.is_none()
    }

    /// "Protect object from accidental deletion": a deny ACE for Everyone that
    /// covers Delete or Delete Subtree on the object itself.
    pub fn protects_from_deletion(&self) -> bool {
        let everyone = super::sid::well_known::everyone();
        self.dacl.iter().flatten().any(|a| {
            matches!(a.ace_type, ace_type::ACCESS_DENIED | ace_type::ACCESS_DENIED_OBJECT)
                && a.flags & ace_flags::INHERIT_ONLY == 0
                && a.mask & (rights::DELETE | rights::DELETE_TREE) != 0
                && a.sid.as_ref() == Some(&everyone)
        })
    }

    /// Effective allow ACEs of the DACL (empty if there is none; see `has_null_dacl`).
    pub fn allow_aces(&self) -> impl Iterator<Item = &Ace> {
        self.dacl
            .iter()
            .flatten()
            .filter(|a| a.is_effective_allow())
    }
}

fn parse_acl(b: &[u8], off: usize) -> Result<Vec<Ace>, SdError> {
    let size = usize::from(u16_at(b, off + 2, "ACL-Header")?);
    let count = u16_at(b, off + 4, "ACL-Header")?;
    let acl = b.get(off..off + size).ok_or(SdError::Truncated("ACL"))?;
    let mut aces = Vec::with_capacity(usize::from(count));
    let mut pos = 8;
    for _ in 0..count {
        let ace_type = *acl.get(pos).ok_or(SdError::Truncated("ACE-Header"))?;
        let flags = *acl.get(pos + 1).ok_or(SdError::Truncated("ACE-Header"))?;
        let ace_size = u16_at(acl, pos + 2, "ACE-Header")?;
        if ace_size < 8 {
            return Err(SdError::BadAceSize(ace_size));
        }
        let body = acl
            .get(pos..pos + usize::from(ace_size))
            .ok_or(SdError::Truncated("ACE"))?;
        aces.push(parse_ace(ace_type, flags, body)?);
        pos += usize::from(ace_size);
    }
    Ok(aces)
}

/// `body` includes the 4-byte header.
fn parse_ace(ace_type: u8, flags: u8, body: &[u8]) -> Result<Ace, SdError> {
    let mask = u32_at(body, 4, "ACE-Maske")?;
    let mut ace = Ace {
        ace_type,
        flags,
        mask,
        object_type: None,
        inherited_object_type: None,
        sid: None,
    };
    match ace_type {
        ace_type::ACCESS_ALLOWED | ace_type::ACCESS_DENIED => {
            ace.sid = Some(sid_at(body, 8)?);
        }
        ace_type::ACCESS_ALLOWED_OBJECT | ace_type::ACCESS_DENIED_OBJECT => {
            let oflags = u32_at(body, 8, "Objekt-ACE")?;
            let mut p = 12;
            if oflags & ACE_OBJECT_TYPE_PRESENT != 0 {
                ace.object_type = Some(guid_at(body, p)?);
                p += 16;
            }
            if oflags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                ace.inherited_object_type = Some(guid_at(body, p)?);
                p += 16;
            }
            ace.sid = Some(sid_at(body, p)?);
        }
        // Audit, alarm and callback ACEs: kept, but not decoded.
        _ => {}
    }
    Ok(ace)
}

/// Encoder for test fixtures (owner + DACL, self-relative).
#[cfg(test)]
pub mod build {
    use super::*;

    pub fn allow(sid: &Sid, mask: u32) -> Ace {
        Ace {
            ace_type: ace_type::ACCESS_ALLOWED,
            flags: 0,
            mask,
            object_type: None,
            inherited_object_type: None,
            sid: Some(sid.clone()),
        }
    }

    pub fn allow_object(sid: &Sid, mask: u32, object_type: Guid) -> Ace {
        Ace {
            ace_type: ace_type::ACCESS_ALLOWED_OBJECT,
            object_type: Some(object_type),
            ..allow(sid, mask)
        }
    }

    pub fn sd(owner: &Sid, aces: &[Ace]) -> Vec<u8> {
        let mut acl = Vec::new();
        for a in aces {
            let mut body = a.mask.to_le_bytes().to_vec();
            if a.ace_type == ace_type::ACCESS_ALLOWED_OBJECT
                || a.ace_type == ace_type::ACCESS_DENIED_OBJECT
            {
                let mut f = 0u32;
                let mut guids = Vec::new();
                if let Some(g) = a.object_type {
                    f |= ACE_OBJECT_TYPE_PRESENT;
                    guids.extend_from_slice(&g.0);
                }
                if let Some(g) = a.inherited_object_type {
                    f |= ACE_INHERITED_OBJECT_TYPE_PRESENT;
                    guids.extend_from_slice(&g.0);
                }
                body.extend_from_slice(&f.to_le_bytes());
                body.extend(guids);
            }
            body.extend(a.sid.as_ref().map(Sid::to_bytes).unwrap_or_default());
            let size = u16::try_from(body.len() + 4).unwrap();
            acl.extend([a.ace_type, a.flags]);
            acl.extend(size.to_le_bytes());
            acl.extend(body);
        }
        let owner_b = owner.to_bytes();
        let off_owner = 20u32;
        let off_dacl = off_owner + u32::try_from(owner_b.len()).unwrap();
        let mut out = vec![1, 0];
        out.extend((SE_DACL_PRESENT | 0x8000).to_le_bytes());
        out.extend(off_owner.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(off_dacl.to_le_bytes());
        out.extend(owner_b);
        out.extend([4, 0]);
        out.extend(u16::try_from(acl.len() + 8).unwrap().to_le_bytes());
        out.extend(u16::try_from(aces.len()).unwrap().to_le_bytes());
        out.extend([0, 0]);
        out.extend(acl);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::sid::well_known as wk;

    const GET_CHANGES: Guid = Guid::from_fields(
        0x1131_f6aa,
        0x9c07,
        0x11d1,
        [0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2],
    );

    /// Hand-assembled: owner BUILTIN\Administrators, one object ACE granting
    /// SYSTEM the extended right DS-Replication-Get-Changes.
    const RAW: [u8; 84] = [
        0x01, 0x00, 0x04, 0x80, // revision, sbz1, control = DACL_PRESENT|SELF_RELATIVE
        0x14, 0x00, 0x00, 0x00, // owner @ 20
        0x00, 0x00, 0x00, 0x00, // group
        0x00, 0x00, 0x00, 0x00, // sacl
        0x24, 0x00, 0x00, 0x00, // dacl @ 36
        0x01, 0x02, 0, 0, 0, 0, 0, 0x05, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0, // S-1-5-32-544
        0x04, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 0x00, // ACL rev 4, size 48, 1 ACE
        0x05, 0x00, 0x28, 0x00, // ACCESS_ALLOWED_OBJECT, flags 0, size 40
        0x00, 0x01, 0x00, 0x00, // mask CONTROL_ACCESS
        0x01, 0x00, 0x00, 0x00, // object type present
        0xaa, 0xf6, 0x31, 0x11, 0x07, 0x9c, 0xd1, 0x11, 0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc,
        0xd2, // GUID
        0x01, 0x01, 0, 0, 0, 0, 0, 0x05, 0x12, 0, 0, 0, // S-1-5-18
    ];

    #[test]
    fn parses_hand_assembled_descriptor() {
        let sd = SecurityDescriptor::parse(&RAW).unwrap();
        assert_eq!(sd.owner, Some(wk::builtin(544)));
        assert_eq!(sd.group, None);
        let dacl = sd.dacl.as_ref().unwrap();
        assert_eq!(dacl.len(), 1);
        let ace = &dacl[0];
        assert_eq!(ace.ace_type, ace_type::ACCESS_ALLOWED_OBJECT);
        assert_eq!(ace.mask, rights::CONTROL_ACCESS);
        assert_eq!(ace.object_type, Some(GET_CHANGES));
        assert_eq!(ace.sid, Some(wk::local_system()));
        assert!(ace.is_effective_allow());
        assert_eq!(sd.allow_aces().count(), 1);
    }

    #[test]
    fn guid_display_and_encoder_roundtrip() {
        assert_eq!(GET_CHANGES.to_string(), "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2");
        let aces = [build::allow_object(&wk::local_system(), rights::CONTROL_ACCESS, GET_CHANGES)];
        assert_eq!(build::sd(&wk::builtin(544), &aces), RAW.to_vec());

        let mut inherit_only = build::allow(&wk::everyone(), rights::GENERIC_ALL);
        inherit_only.flags = ace_flags::INHERIT_ONLY | ace_flags::CONTAINER_INHERIT;
        let mut deny = build::allow(&wk::everyone(), rights::WRITE_DAC);
        deny.ace_type = ace_type::ACCESS_DENIED;
        let mut inherited = build::allow(&wk::authenticated_users(), rights::READ_PROP);
        inherited.flags = ace_flags::INHERITED;
        let raw = build::sd(&wk::local_system(), &[inherit_only.clone(), deny.clone(), inherited.clone()]);
        let sd = SecurityDescriptor::parse(&raw).unwrap();
        assert_eq!(sd.dacl.as_deref(), Some(&[inherit_only, deny, inherited][..]));
        let eff: Vec<_> = sd.allow_aces().collect();
        assert_eq!(eff.len(), 1);
        assert!(eff[0].is_inherited());
    }

    #[test]
    fn rejects_malformed() {
        assert!(SecurityDescriptor::parse(&[]).is_err());
        assert_eq!(SecurityDescriptor::parse(&[2; 20]), Err(SdError::BadRevision(2)));
        assert!(SecurityDescriptor::parse(&RAW[..60]).is_err());
        let mut bad = RAW;
        bad[38] = 0xFF; // ACL size beyond end
        assert!(SecurityDescriptor::parse(&bad).is_err());
        let mut bad = RAW;
        bad[46] = 0x04; // ACE size < 8
        assert_eq!(SecurityDescriptor::parse(&bad), Err(SdError::BadAceSize(4)));
        // Owner offset beyond end.
        let mut bad = RAW;
        bad[4] = 0xF0;
        assert!(SecurityDescriptor::parse(&bad).is_err());
    }

    #[test]
    fn unknown_ace_type_is_kept_but_not_effective() {
        let mut raw = RAW;
        raw[44] = 0x11; // SYSTEM_MANDATORY_LABEL
        let sd = SecurityDescriptor::parse(&raw).unwrap();
        let ace = &sd.dacl.unwrap()[0];
        assert_eq!(ace.sid, None);
        assert!(!ace.is_effective_allow());
    }

    #[test]
    fn deletion_protection_needs_everyone_deny() {
        let owner = Sid::new(5, &[21, 1, 2, 3, 512]);
        let deny = |sid: &Sid, mask| Ace { ace_type: ace_type::ACCESS_DENIED, ..build::allow(sid, mask) };
        let parse = |aces: &[Ace]| SecurityDescriptor::parse(&build::sd(&owner, aces)).unwrap();
        let everyone = super::super::sid::well_known::everyone();
        assert!(parse(&[deny(&everyone, rights::DELETE | rights::DELETE_TREE)]).protects_from_deletion());
        assert!(!parse(&[build::allow(&everyone, rights::DELETE)]).protects_from_deletion());
        assert!(!parse(&[deny(&owner, rights::DELETE)]).protects_from_deletion());
        assert!(!parse(&[deny(&everyone, rights::READ_PROP)]).protects_from_deletion());
        assert!(!parse(&[]).protects_from_deletion());
    }
}
