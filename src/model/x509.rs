//! Minimal X.509 reader for CA certificates (cACertificate, DER): only the
//! facts the PKI strength checks need. Nothing is verified, no raw data kept.
//! shortcut: no extensions, no EC curve, no PSS parameters; upgrade to a real
//! parser crate if more certificate content is ever evaluated.

use super::time::parse_generalized_time;

/// Derived facts of one certificate.
#[derive(Debug, Clone, PartialEq)]
pub struct CertFacts {
    pub subject_cn: String,
    /// "RSA", "DSA", "EC" or the dotted OID.
    pub key_alg: String,
    /// Modulus bits (RSA) / prime bits (DSA); 0 = unknown (EC).
    pub key_bits: u32,
    /// RSA public exponent (saturated at u64::MAX).
    pub exponent: Option<u64>,
    pub sig_oid: String,
    /// "MD2", "MD4", "MD5", "SHA-0", "SHA-1", "SHA-2" or "unbekannt".
    pub sig_hash: String,
    pub not_after: Option<i64>,
    /// issuer == subject.
    pub self_signed: bool,
}

/// (tag, content, rest)
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, d) = d.split_first()?;
    let (&l0, d) = d.split_first()?;
    let (len, d) = if l0 < 0x80 {
        (usize::from(l0), d)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 || d.len() < n {
            return None;
        }
        (d[..n].iter().fold(0usize, |a, &b| (a << 8) | usize::from(b)), &d[n..])
    };
    (d.len() >= len).then(|| (tag, &d[..len], &d[len..]))
}

fn expect(d: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    tlv(d).filter(|(t, ..)| *t == tag).map(|(_, c, r)| (c, r))
}

fn oid(c: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut v = 0u64;
    for &b in c {
        v = (v << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = (v / 40).min(2);
                parts.push(first);
                parts.push(v - first * 40);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// Significant bits of a positive INTEGER content.
fn int_bits(c: &[u8]) -> u32 {
    let s = c.iter().position(|&b| b != 0).map_or(&[][..], |i| &c[i..]);
    s.first().map_or(0, |f| s.len() as u32 * 8 - f.leading_zeros())
}

fn name_cn(name: &[u8]) -> Option<String> {
    let mut rest = name;
    while let Some((set, r)) = expect(rest, 0x31) {
        rest = r;
        let Some((atv, _)) = expect(set, 0x30) else { continue };
        let Some((o, v)) = expect(atv, 0x06) else { continue };
        if oid(o) == "2.5.4.3" {
            let (tag, s, _) = tlv(v)?;
            return Some(if tag == 0x1e {
                // BMPString
                let u: Vec<u16> = s.chunks_exact(2).map(|p| u16::from_be_bytes([p[0], p[1]])).collect();
                String::from_utf16_lossy(&u)
            } else {
                String::from_utf8_lossy(s).into_owned()
            });
        }
    }
    None
}

fn time(d: &[u8]) -> Option<i64> {
    let (tag, c, _) = tlv(d)?;
    let s = std::str::from_utf8(c).ok()?;
    match tag {
        0x17 => {
            let yy: u32 = s.get(..2)?.parse().ok()?;
            let century = if yy < 50 { "20" } else { "19" };
            parse_generalized_time(&format!("{century}{s}"))
        }
        0x18 => parse_generalized_time(s),
        _ => None,
    }
}

/// RSASSA-PSS-params (RFC 4055): hashAlgorithm is [0]; if absent it is SHA-1.
fn pss_hash(params: &[u8]) -> &'static str {
    let Some((seq, _)) = expect(params, 0x30) else {
        return if params.is_empty() { "SHA-1" } else { "unbekannt" };
    };
    let Some((0xA0, explicit, _)) = tlv(seq) else { return "SHA-1" };
    let Some((o, _)) = expect(explicit, 0x30).and_then(|(alg, _)| expect(alg, 0x06)) else {
        return "unbekannt";
    };
    match oid(o).as_str() {
        "1.3.14.3.2.26" => "SHA-1",
        "1.2.840.113549.2.5" => "MD5",
        h if h.starts_with("2.16.840.1.101.3.4.2.") => "SHA-2",
        _ => "unbekannt",
    }
}

fn hash_of(sig_oid: &str) -> &'static str {
    match sig_oid {
        "1.2.840.113549.1.1.2" => "MD2",
        "1.2.840.113549.1.1.3" | "1.3.14.3.2.2" | "1.3.14.3.2.4" => "MD4",
        "1.2.840.113549.1.1.4" | "1.3.14.3.2.3" => "MD5",
        "1.3.14.3.2.13" | "1.3.14.3.2.15" => "SHA-0",
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" | "1.3.14.3.2.27" | "1.2.840.10040.4.3" | "1.2.840.10045.4.1" => "SHA-1",
        "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13"
        | "1.2.840.113549.1.1.14"
        | "1.2.840.10045.4.3.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10045.4.3.3"
        | "1.2.840.10045.4.3.4"
        | "2.16.840.1.101.3.4.3.1"
        | "2.16.840.1.101.3.4.3.2" => "SHA-2",
        _ => "unbekannt",
    }
}

/// None = not a parseable certificate.
pub fn parse(der: &[u8]) -> Option<CertFacts> {
    let (cert, _) = expect(der, 0x30)?;
    let (tbs, _) = expect(cert, 0x30)?;
    // Optional [0] version, then serial.
    let mut r = tbs;
    if let Some((_, rest)) = expect(r, 0xa0) {
        r = rest;
    }
    let (_, r) = expect(r, 0x02)?; // serial
    let (_, r) = expect(r, 0x30)?; // inner signature algorithm
    let (issuer, r) = expect(r, 0x30)?;
    let (validity, r) = expect(r, 0x30)?;
    let (subject, r) = expect(r, 0x30)?;
    let (spki, _) = expect(r, 0x30)?;

    // The outer signatureAlgorithm is the one that was actually signed with.
    let (_, after_tbs) = expect(cert, 0x30)?;
    let (sig_alg, _) = expect(after_tbs, 0x30)?;
    let (sig_o, sig_params) = expect(sig_alg, 0x06)?;
    let sig_oid = oid(sig_o);
    // RSASSA-PSS names its hash in the parameters, not in the OID.
    let sig_hash = if sig_oid == "1.2.840.113549.1.1.10" { pss_hash(sig_params) } else { hash_of(&sig_oid) };

    let (_, _, after_nb) = tlv(validity)?;
    let not_after = time(after_nb);

    let (alg, bits) = expect(spki, 0x30)?;
    let (alg_o, params) = expect(alg, 0x06)?;
    let (bit_string, _) = expect(bits, 0x03)?;
    let key = bit_string.get(1..)?;
    let (key_alg, key_bits, exponent) = match oid(alg_o).as_str() {
        "1.2.840.113549.1.1.1" => {
            let (seq, _) = expect(key, 0x30)?;
            let (n, r) = expect(seq, 0x02)?;
            let (e, _) = expect(r, 0x02)?;
            let sig: Vec<u8> = e.iter().copied().skip_while(|&b| b == 0).collect();
            let exp = if sig.len() > 8 { u64::MAX } else { sig.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)) };
            ("RSA".to_owned(), int_bits(n), Some(exp))
        }
        "1.2.840.10040.4.1" => {
            let bits = expect(params, 0x30)
                .and_then(|(p, _)| expect(p, 0x02))
                .map_or(0, |(p, _)| int_bits(p));
            ("DSA".to_owned(), bits, None)
        }
        "1.2.840.10045.2.1" => ("EC".to_owned(), 0, None),
        other => (other.to_owned(), 0, None),
    };

    Some(CertFacts {
        subject_cn: name_cn(subject).unwrap_or_default(),
        key_alg,
        key_bits,
        exponent,
        sig_hash: sig_hash.to_owned(),
        sig_oid,
        not_after,
        self_signed: issuer == subject,
    })
}

/// Hand-built DER for tests (also used by the collector/check tests).
#[cfg(test)]
pub mod fixture {
    pub fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if c.len() < 0x80 {
            v.push(c.len() as u8);
        } else {
            v.extend([0x82, (c.len() >> 8) as u8, c.len() as u8]);
        }
        v.extend(c);
        v
    }

    fn name(cn: &str) -> Vec<u8> {
        let atv = [tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())].concat();
        tlv(0x30, &tlv(0x31, &tlv(0x30, &atv)))
    }

    /// RSA certificate. `sig_oid` is DER content of the OID, e.g. sha1WithRSA
    /// = 2A 86 48 86 F7 0D 01 01 05. `bits` is a multiple of 8; `exp` the exponent.
    pub fn rsa_cert(subject: &str, issuer: &str, bits: usize, exp: &[u8], sig_oid: &[u8], not_after: &str) -> Vec<u8> {
        let mut n = vec![0x00, 0xc5];
        n.extend(std::iter::repeat_n(0x11, bits / 8 - 1));
        let rsa_key = tlv(0x30, &[tlv(0x02, &n), tlv(0x02, exp)].concat());
        let mut bs = vec![0x00];
        bs.extend(rsa_key);
        let rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let spki = tlv(0x30, &[tlv(0x30, &[tlv(0x06, &rsa_oid), tlv(0x05, &[])].concat()), tlv(0x03, &bs)].concat());
        let sig_alg = tlv(0x30, &[tlv(0x06, sig_oid), tlv(0x05, &[])].concat());
        let validity = tlv(0x30, &[tlv(0x17, b"200101000000Z"), tlv(0x17, not_after.as_bytes())].concat());
        let tbs = tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                sig_alg.clone(),
                name(issuer),
                validity,
                name(subject),
                spki,
            ]
            .concat(),
        );
        tlv(0x30, &[tbs, sig_alg, tlv(0x03, &[0x00, 1, 2, 3])].concat())
    }

    pub const SHA1_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
    pub const SHA256_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    pub const MD5_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
}

#[cfg(test)]
mod tests {
    use super::fixture::*;
    use super::*;

    #[test]
    fn pss_hash_comes_from_parameters() {
        use super::fixture::tlv;
        let alg = |o: &[u8]| tlv(0x30, &tlv(0x06, o));
        let sha256 = tlv(0x30, &tlv(0xA0, &alg(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])));
        assert_eq!(super::pss_hash(&sha256), "SHA-2");
        assert_eq!(super::pss_hash(&tlv(0x30, &[])), "SHA-1");
        assert_eq!(super::pss_hash(&[]), "SHA-1");
        assert_eq!(super::pss_hash(&[0x05, 0x00]), "unbekannt");
    }

    #[test]
    fn parses_rsa_root() {
        let der = rsa_cert("Corp Root CA", "Corp Root CA", 1024, &[0x01, 0x00, 0x01], &SHA1_RSA, "301231235959Z");
        let f = parse(&der).unwrap();
        assert_eq!(f.subject_cn, "Corp Root CA");
        assert_eq!((f.key_alg.as_str(), f.key_bits, f.exponent), ("RSA", 1024, Some(65537)));
        assert_eq!((f.sig_oid.as_str(), f.sig_hash.as_str()), ("1.2.840.113549.1.1.5", "SHA-1"));
        assert_eq!(f.not_after, Some(1_924_991_999)); // 2030-12-31T23:59:59Z
        assert!(f.self_signed);
    }

    #[test]
    fn parses_intermediate_and_small_exponent() {
        let der = rsa_cert("Issuing CA", "Corp Root CA", 2048, &[0x03], &MD5_RSA, "491231235959Z");
        let f = parse(&der).unwrap();
        assert_eq!((f.key_bits, f.exponent, f.sig_hash.as_str()), (2048, Some(3), "MD5"));
        assert!(!f.self_signed);
        assert_eq!(parse(&rsa_cert("A", "A", 4096, &[1, 0, 1], &SHA256_RSA, "491231235959Z")).unwrap().sig_hash, "SHA-2");
    }

    #[test]
    fn garbage_is_none() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x30, 0x05, 1, 2]).is_none());
        let der = rsa_cert("A", "A", 1024, &[3], &SHA1_RSA, "301231235959Z");
        assert!(parse(&der[..der.len() / 2]).is_none());
    }
}
