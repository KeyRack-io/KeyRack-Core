// Copyright 2026 KeyRack Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of KeyRack.
//
// KeyRack is free software: you can redistribute it and/or modify it under
// the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// KeyRack is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for
// more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with KeyRack. If not, see <https://www.gnu.org/licenses/>.
//
// Alternative commercial licensing is available; contact the Licensor.

//! Startup readback of every loaded TLS leaf certificate.
//!
//! Certificates are read once at startup and never reloaded, so a renewed leaf
//! takes effect only after a restart. To make that observable, each load site
//! emits one record from the exact bytes it loaded: the certificate role, the
//! SHA-256 of the leaf's DER encoding (comparable with a peer's handshake or
//! pin), its `notAfter`, and
//! the pod generation from `KEYRACK_POD_GENERATION` (set by the deployment,
//! for example from the downward API; `unset` when absent).
//!
//! This is observation only. It never changes what is loaded, never fails
//! startup, and logs no key material. TLS validation stays with `rustls`.

use base64::Engine;
use sha2::{Digest, Sha256};

/// Environment variable carrying the deployment's pod generation.
pub const POD_GENERATION_ENV: &str = "KEYRACK_POD_GENERATION";
const POD_GENERATION_LIMIT: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub struct LeafRecord {
    /// Lowercase hex SHA-256 of the leaf certificate's DER encoding.
    pub sha256: String,
    /// RFC 3339 UTC `notAfter`, or `unparsed` if the validity could not be read.
    pub not_after: String,
}

/// Describe the first certificate (the leaf) in a PEM bundle.
pub fn leaf_record(pem: &[u8]) -> Option<LeafRecord> {
    let der = first_certificate_der(pem)?;
    Some(LeafRecord {
        sha256: format!("{:x}", Sha256::digest(&der)),
        not_after: not_after(&der).unwrap_or_else(|| "unparsed".into()),
    })
}

/// Decode the first `CERTIFICATE` PEM block. Other block types are skipped.
fn first_certificate_der(pem: &[u8]) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = std::str::from_utf8(pem).ok()?;
    let body = &text[text.find(BEGIN)? + BEGIN.len()..];
    let body = &body[..body.find(END)?];
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()
}

/// Emit the startup record for one loaded leaf. Never fails.
pub fn record(role: &'static str, pem: &[u8]) {
    let generation = pod_generation(std::env::var(POD_GENERATION_ENV).ok());
    if let Some(leaf) = leaf_record(pem) {
        tracing::info!(
            certificate_role = role,
            leaf_sha256 = %leaf.sha256,
            not_after = %leaf.not_after,
            pod_generation = %generation,
            "TLS leaf loaded"
        );
    } else {
        tracing::warn!(
            certificate_role = role,
            pod_generation = %generation,
            "TLS leaf loaded but not readable for readback"
        );
    }
}

/// Bounded, printable value only: the variable is deployment input, not trusted text.
fn pod_generation(value: Option<String>) -> String {
    match value {
        Some(v)
            if !v.is_empty()
                && v.len() <= POD_GENERATION_LIMIT
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b)) =>
        {
            v
        }
        Some(_) => "invalid".into(),
        None => "unset".into(),
    }
}

/// Read one DER TLV header; return (tag, content start, content end).
fn tlv(der: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    let tag = *der.get(at)?;
    let first = *der.get(at + 1)?;
    let (len, start) = if first < 0x80 {
        (usize::from(first), at + 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | usize::from(*der.get(at + 2 + i)?);
        }
        (len, at + 2 + count)
    };
    let end = start.checked_add(len)?;
    (end <= der.len()).then_some((tag, start, end))
}

/// `Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL,
/// serialNumber, signature, issuer, validity SEQUENCE { notBefore, notAfter } ... } ... }`
fn not_after(der: &[u8]) -> Option<String> {
    let (0x30, cert, _) = tlv(der, 0)? else {
        return None;
    };
    let (0x30, tbs_start, tbs_end) = tlv(der, cert)? else {
        return None;
    };
    // Bound every later read to `tbsCertificate`.
    let tbs = &der[..tbs_end];
    let mut at = tbs_start;
    if tlv(tbs, at)?.0 == 0xa0 {
        at = tlv(tbs, at)?.2;
    }
    for _ in 0..3 {
        at = tlv(tbs, at)?.2; // serialNumber, signature, issuer
    }
    let (0x30, validity, _) = tlv(tbs, at)? else {
        return None;
    };
    let not_before_end = tlv(tbs, validity)?.2;
    let (tag, start, end) = tlv(tbs, not_before_end)?;
    time(tag, &tbs[start..end])
}

/// `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`), as RFC 5280 requires.
fn time(tag: u8, bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy: u32 = digits[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        (0x18, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let part = |i: usize| rest[i..i + 2].to_owned();
    Some(format!(
        "{year:04}-{}-{}T{}:{}:{}Z",
        part(0),
        part(2),
        part(4),
        part(6),
        part(8)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv_bytes(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    /// Minimal structurally valid certificate DER with the given validity times.
    fn cert(not_after: (u8, &str), versioned: bool, padding: usize) -> Vec<u8> {
        let mut tbs = Vec::new();
        if versioned {
            tbs.extend(tlv_bytes(0xa0, &tlv_bytes(0x02, &[2])));
        }
        tbs.extend(tlv_bytes(0x02, &[1]));
        tbs.extend(tlv_bytes(0x30, &[]));
        tbs.extend(tlv_bytes(0x30, &vec![0x05; padding]));
        let mut validity = tlv_bytes(0x17, b"250101000000Z");
        validity.extend(tlv_bytes(not_after.0, not_after.1.as_bytes()));
        tbs.extend(tlv_bytes(0x30, &validity));
        let mut body = tlv_bytes(0x30, &tbs);
        body.extend(tlv_bytes(0x30, &[]));
        body.extend(tlv_bytes(0x03, &[0]));
        tlv_bytes(0x30, &body)
    }

    fn pem(der: &[u8]) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n").into_bytes()
    }

    #[test]
    fn reports_der_sha256_and_utc_not_after() {
        let der = cert((0x17, "270315120000Z"), true, 0);
        let record = leaf_record(&pem(&der)).unwrap();
        assert_eq!(record.sha256, format!("{:x}", Sha256::digest(&der)));
        assert_eq!(record.not_after, "2027-03-15T12:00:00Z");
    }

    #[test]
    fn reads_generalized_time_unversioned_and_long_form_lengths() {
        let der = cert((0x18, "20510101000000Z"), false, 300);
        assert_eq!(
            leaf_record(&pem(&der)).unwrap().not_after,
            "2051-01-01T00:00:00Z"
        );
        assert_eq!(
            leaf_record(&pem(&cert((0x17, "491231235959Z"), true, 0)))
                .unwrap()
                .not_after,
            "2049-12-31T23:59:59Z"
        );
    }

    #[test]
    fn describes_only_the_first_certificate_of_a_chain() {
        let leaf = cert((0x17, "270101000000Z"), true, 0);
        let mut bundle = pem(&leaf);
        bundle.extend(pem(&cert((0x17, "350101000000Z"), true, 0)));
        let record = leaf_record(&bundle).unwrap();
        assert_eq!(record.sha256, format!("{:x}", Sha256::digest(&leaf)));
        assert_eq!(record.not_after, "2027-01-01T00:00:00Z");
    }

    #[test]
    fn malformed_input_never_panics() {
        assert_eq!(leaf_record(b"not a pem"), None);
        let der = cert((0x17, "27031512000Z"), true, 0);
        assert_eq!(leaf_record(&pem(&der)).unwrap().not_after, "unparsed");
        let mut truncated = cert((0x17, "270315120000Z"), true, 0);
        truncated.truncate(20);
        assert_eq!(leaf_record(&pem(&truncated)).unwrap().not_after, "unparsed");
        for cut in 0..40 {
            let full = cert((0x18, "20510101000000Z"), true, 0);
            let _ = not_after(&full[..cut.min(full.len())]);
        }
        assert_eq!(not_after(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn matches_a_real_certificate() {
        let mut params = rcgen::CertificateParams::new(vec!["keyrack.test".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2031, 5, 6);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let record = leaf_record(cert.pem().as_bytes()).unwrap();
        assert_eq!(record.sha256, format!("{:x}", Sha256::digest(cert.der())));
        assert_eq!(record.not_after, "2031-05-06T00:00:00Z");
    }

    #[test]
    fn skips_private_key_blocks_and_never_reads_them() {
        let leaf = cert((0x17, "270101000000Z"), true, 0);
        // A non-certificate PEM block (label built at runtime: no key literal in source).
        let label = ["PRIVATE", "KEY"].join(" ");
        let mut bundle =
            format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n").into_bytes();
        bundle.extend(pem(&leaf));
        let record = leaf_record(&bundle).unwrap();
        assert_eq!(record.sha256, format!("{:x}", Sha256::digest(&leaf)));
    }

    #[test]
    fn pod_generation_is_bounded_and_printable() {
        assert_eq!(pod_generation(None), "unset");
        assert_eq!(pod_generation(Some("7".into())), "7");
        assert_eq!(pod_generation(Some("rs-5d9c8:3".into())), "rs-5d9c8:3");
        assert_eq!(pod_generation(Some(String::new())), "invalid");
        assert_eq!(pod_generation(Some("a\nb".into())), "invalid");
        assert_eq!(pod_generation(Some("x".repeat(129))), "invalid");
    }
}
