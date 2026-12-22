//! Category "Zertifikatsdienste (AD CS)": strength of the CA certificates
//! themselves (key length, signature hash, RSA exponent / DSA). Data comes from
//! the cACertificate attribute of Enrollment Services / Certification
//! Authorities / AIA, reduced to derived facts (`model::x509`).
//! PKI-012 (ROCA) is deliberately not implemented, see ARCHITECTURE.md.

use super::{AffectedObject, Category, Check, CheckMeta, Context, Outcome, Severity};
use crate::model::pki::CaCert;
use crate::model::time::format_date;

const REF_PC: &str = "https://www.pingcastle.com/PingCastleFiles/ADRuleList.html";
/// 2030-01-01T00:00:00Z
const YEAR_2030: i64 = 1_893_456_000;

/// Runs `judge` over all CA certificates that are still valid (an expired
/// certificate is no longer trusted; shortcut: they are skipped silently).
/// `judge` returns severity and a detail text for a weak certificate.
fn cert_check(ctx: &Context<'_>, noun: &str, judge: fn(&CaCert) -> Option<(Severity, String)>) -> Outcome {
    let pki = ctx.snap.pki.as_ref().filter(|p| !p.authorities.is_empty());
    let ad_certs = pki.and_then(|p| p.ca_certs.as_ref());
    let gpo_certs = ctx.snap.sysvol.iter().flat_map(|s| &s.ca_certs);
    let mut severity = Severity::Low;
    let mut affected = Vec::new();
    for c in ad_certs.into_iter().flatten().chain(gpo_certs).filter(|c| c.not_after.is_none_or(|t| t >= ctx.snap.collected_at)) {
        let Some((s, detail)) = judge(c) else { continue };
        severity = if affected.is_empty() { s } else { severity.min(s) };
        let until = c.not_after.map_or(String::new(), |t| format!(", gültig bis {}", format_date(t)));
        let role = if c.is_root { "Root-CA" } else { "untergeordnete CA" };
        affected.push(AffectedObject::new(
            c.subject_cn.clone(),
            c.dn.clone(),
            if c.source == "GPO" {
                format!("{detail} ({role}, verteilt per GPO {}{until})", super::gpo_pol::label(ctx, &c.dn))
            } else {
                format!("{detail} ({role}, {}{until})", c.source)
            },
        ));
    }
    if affected.is_empty() {
        let Some(pki) = pki else {
            return Outcome::NotApplicable("Keine Enterprise-Zertifizierungsstelle erfasst.".into());
        };
        let Some(certs) = ad_certs else {
            return Outcome::NotApplicable("CA-Zertifikate nicht erfasst (älterer Snapshot oder fehlende Leserechte).".into());
        };
        // "Passed" needs every CA certificate to have been judged.
        if certs.is_empty() || pki.ca_certs_unreadable > 0 {
            return Outcome::NotApplicable("CA-Zertifikate fehlen oder waren nicht lesbar.".into());
        }
        return Outcome::Pass;
    }
    Outcome::Finding {
        severity,
        summary: format!("{} CA-Zertifikate {noun}.", affected.len()),
        affected,
    }
}

// ---------------------------------------------------------------- PKI-009

pub struct WeakKeyLength;

static PKI_009: CheckMeta = CheckMeta {
    id: "PKI-009",
    title: "CA-Zertifikat mit zu kurzem RSA-Schlüssel",
    category: Category::Pki,
    rationale: "RSA-Schlüssel unter 2048 Bit gelten als faktorisierbar (unter 1024 Bit praktisch \
                sofort). Wer den Schlüssel einer CA berechnet, kann beliebige Zertifikate \
                ausstellen, auch für Domänenanmeldung per Smartcard/PKINIT. Root-CAs mit weniger \
                als 3072 Bit und Laufzeit über 2030 hinaus halten die BSI-Empfehlung nicht ein.",
    recommendation: "CA-Hierarchie mit mindestens 2048 Bit (besser 4096 Bit für Root-CAs) neu \
                     aufbauen bzw. die CA mit neuem Schlüssel erneuern und das alte Zertifikat \
                     aus NTAuthCertificates und den Vertrauensspeichern entfernen.",
    references: &[REF_PC],
};

impl Check for WeakKeyLength {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_009
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        cert_check(ctx, "haben einen zu kurzen RSA-Schlüssel", |c| {
            if c.key_alg != "RSA" || c.key_bits == 0 {
                return None;
            }
            let sev = match c.key_bits {
                0..1024 => Severity::Critical,
                1024..2048 => Severity::High,
                // shortcut: only roots are judged against 3072 Bit; upgrade if intermediates should be too.
                2048..3072 if c.is_root && c.not_after.is_some_and(|t| t > YEAR_2030) => Severity::Low,
                _ => return None,
            };
            Some((sev, format!("RSA {} Bit", c.key_bits)))
        })
    }
}

// ---------------------------------------------------------------- PKI-010

pub struct WeakSignatureHash;

static PKI_010: CheckMeta = CheckMeta {
    id: "PKI-010",
    title: "CA-Zertifikat mit schwachem Signatur-Hash (MD2/MD4/MD5/SHA-0/SHA-1)",
    category: Category::Pki,
    rationale: "Zertifikate, die mit MD2, MD4, MD5 oder SHA-0 signiert sind, lassen sich fälschen \
                (Kollisionsangriffe, so wurde 2012 Flame-Malware mit gefälschtem Microsoft-\
                Zertifikat signiert). SHA-1 ist ebenfalls gebrochen und wird von Browsern und \
                Windows nicht mehr akzeptiert.",
    recommendation: "Betroffene CA-Zertifikate mit SHA-256 oder stärker neu ausstellen bzw. die \
                     CA-Hierarchie migrieren (Hash-Algorithmus der CA per certutil umstellen).",
    references: &[REF_PC],
};

impl Check for WeakSignatureHash {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_010
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        cert_check(ctx, "sind mit einem schwachen Hash signiert", |c| {
            let sev = match c.sig_hash.as_str() {
                "MD2" | "MD4" | "MD5" | "SHA-0" => Severity::High,
                "SHA-1" => Severity::Medium,
                _ => return None,
            };
            Some((sev, format!("Signatur mit {}", c.sig_hash)))
        })
    }
}

// ---------------------------------------------------------------- PKI-011

pub struct WeakKeyParameters;

static PKI_011: CheckMeta = CheckMeta {
    id: "PKI-011",
    title: "CA-Zertifikat mit schwachem RSA-Exponenten oder DSA-Schlüssel",
    category: Category::Pki,
    rationale: "Ein öffentlicher RSA-Exponent unter 65537 (z. B. 3) ermöglicht Fälschungen von \
                Signaturen bei fehlerhafter Prüfung (Bleichenbacher) und ist unüblich. DSA-\
                Schlüssel in CA-Zertifikaten sind veraltet und werden von aktuellen Windows-\
                Komponenten kaum noch unterstützt.",
    recommendation: "CA-Zertifikat mit RSA (mindestens 2048 Bit, Exponent 65537) neu ausstellen.",
    references: &[REF_PC],
};

impl Check for WeakKeyParameters {
    fn meta(&self) -> &'static CheckMeta {
        &PKI_011
    }
    fn run(&self, ctx: &Context<'_>) -> Outcome {
        cert_check(ctx, "haben schwache Schlüsselparameter", |c| match (c.key_alg.as_str(), c.exponent) {
            ("RSA", Some(e)) if e < 65537 => Some((Severity::Medium, format!("RSA-Exponent {e}"))),
            ("DSA", _) => Some((Severity::Medium, "DSA-Schlüssel".into())),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use crate::config::Thresholds;
    use crate::model::Snapshot;
    use crate::model::pki::{CertAuthority, Pki};

    fn cert(bits: u32, root: bool, hash: &str, exp: u64) -> CaCert {
        CaCert {
            source: "AIA".into(),
            dn: "CN=X,CN=AIA".into(),
            subject_cn: "X".into(),
            is_root: root,
            key_alg: "RSA".into(),
            key_bits: bits,
            exponent: Some(exp),
            sig_hash: hash.into(),
            sig_oid: String::new(),
            not_after: Some(YEAR_2030 + 86_400 * 365),
        }
    }

    fn snap(certs: Option<Vec<CaCert>>) -> Snapshot {
        let mut s = base();
        s.collected_at = 1_765_965_600; // 2025-12
        s.pki = Some(Pki {
            authorities: vec![CertAuthority {
                enrollment_urls: None,
                name: "CORP-CA".into(),
                dn: "CN=CORP-CA".into(),
                dns_host_name: None,
                templates: vec![],
                security_descriptor: None,
            }],
            ca_certs: certs,
            ..Pki::default()
        });
        s
    }

    fn run(c: &dyn Check, s: &Snapshot) -> Outcome {
        let t = Thresholds::default();
        c.run(&Context::new(s, &t))
    }

    fn sev(o: Outcome) -> Severity {
        match o {
            Outcome::Finding { severity, .. } => severity,
            other => panic!("Finding erwartet, war {other:?}"),
        }
    }

    #[test]
    fn not_applicable_without_data() {
        assert!(matches!(run(&WeakKeyLength, &base()), Outcome::NotApplicable(_)));
        assert!(matches!(run(&WeakKeyLength, &snap(None)), Outcome::NotApplicable(_)));
    }

    #[test]
    fn key_length_tiers() {
        let s = |bits, root| snap(Some(vec![cert(bits, root, "SHA-2", 65537)]));
        assert_eq!(sev(run(&WeakKeyLength, &s(512, false))), Severity::Critical);
        assert_eq!(sev(run(&WeakKeyLength, &s(1024, false))), Severity::High);
        assert_eq!(sev(run(&WeakKeyLength, &s(2048, true))), Severity::Low);
        assert_eq!(run(&WeakKeyLength, &s(2048, false)), Outcome::Pass);
        assert_eq!(run(&WeakKeyLength, &s(3072, true)), Outcome::Pass);
        // Root ending before 2030: no Low finding.
        let mut c = cert(2048, true, "SHA-2", 65537);
        c.not_after = Some(YEAR_2030 - 1);
        assert_eq!(run(&WeakKeyLength, &snap(Some(vec![c]))), Outcome::Pass);
    }

    #[test]
    fn expired_certificates_are_ignored() {
        let mut c = cert(512, false, "MD5", 3);
        c.not_after = Some(1_000_000_000);
        let s = snap(Some(vec![c]));
        assert_eq!(run(&WeakKeyLength, &s), Outcome::Pass);
        assert_eq!(run(&WeakSignatureHash, &s), Outcome::Pass);
    }

    #[test]
    fn gpo_certificates_count_without_enterprise_ca() {
        let mut c = cert(2048, true, "SHA-1", 65537);
        (c.source, c.dn) = ("GPO".into(), "{A}".into());
        let mut s = base();
        s.collected_at = 1_765_965_600;
        s.sysvol = Some(crate::model::Sysvol { ca_certs: vec![c], ..Default::default() });
        let Outcome::Finding { affected, .. } = run(&WeakSignatureHash, &s) else { panic!("Fund erwartet") };
        assert!(affected[0].detail.contains("GPO {A}"));
        s.sysvol.as_mut().unwrap().ca_certs[0].not_after = Some(1_000_000_000); // expired
        assert!(matches!(run(&WeakSignatureHash, &s), Outcome::NotApplicable(_)));
    }

    #[test]
    fn hash_and_parameters() {
        let s = snap(Some(vec![cert(2048, false, "SHA-1", 65537), cert(4096, true, "MD5", 65537)]));
        let Outcome::Finding { severity, affected, .. } = run(&WeakSignatureHash, &s) else { panic!() };
        assert_eq!((severity, affected.len()), (Severity::High, 2));
        assert_eq!(run(&WeakKeyParameters, &s), Outcome::Pass);

        let mut dsa = cert(1024, false, "SHA-2", 0);
        dsa.key_alg = "DSA".into();
        let s = snap(Some(vec![cert(2048, false, "SHA-2", 3), dsa]));
        let Outcome::Finding { severity, affected, .. } = run(&WeakKeyParameters, &s) else { panic!() };
        assert_eq!((severity, affected.len()), (Severity::Medium, 2));
        // DSA is not judged by the RSA length check.
        assert_eq!(run(&WeakKeyLength, &s), Outcome::Pass);
    }
}
