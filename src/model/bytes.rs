//! Binary blob that serializes as lowercase hex (security descriptors etc.).

use std::fmt::Write as _;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Bytes {
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(self.0.len() * 2);
        for b in &self.0 {
            // Writing to a String cannot fail.
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() % 2 != 0 {
            return None;
        }
        s.as_bytes()
            .chunks_exact(2)
            .map(|c| {
                let pair = std::str::from_utf8(c).ok()?;
                u8::from_str_radix(pair, 16).ok()
            })
            .collect::<Option<Vec<u8>>>()
            .map(Bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Bytes::from_hex(&s).ok_or_else(|| serde::de::Error::custom("ungültiger Hex-String"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let b = Bytes(vec![0x00, 0x01, 0xab, 0xff]);
        assert_eq!(b.to_hex(), "0001abff");
        assert_eq!(Bytes::from_hex("0001ABff"), Some(b.clone()));
        let json = serde_json::to_string(&b).unwrap();
        assert_eq!(serde_json::from_str::<Bytes>(&json).unwrap(), b);
    }

    #[test]
    fn hex_invalid() {
        assert_eq!(Bytes::from_hex("abc"), None);
        assert_eq!(Bytes::from_hex("zz"), None);
        assert_eq!(Bytes::from_hex("äa"), None);
    }
}
