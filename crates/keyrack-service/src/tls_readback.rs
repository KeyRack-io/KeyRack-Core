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

//! Startup readback of each TLS leaf certificate built into a TLS configuration.
//!
//! Certificates are read once at startup and never reloaded, so a renewed leaf
//! takes effect only after a restart. Each load site observes the exact bytes
//! it reads, before any key is appended, and emits the record only after the
//! TLS configuration (server config, client config or client) has been built
//! from those bytes. The record gives the certificate role, the SHA-256 of
//! the leaf's DER encoding, its `notAfter` (both from the same decoded leaf)
//! and the generation from `KEYRACK_POD_GENERATION`.
//!
//! Scope: local construction only. A record does not show that a listener
//! bound, that a handshake happened or that a peer accepted the leaf. It is
//! observation only: it never changes what is loaded, never fails startup and
//! never decodes or logs key material (only `CERTIFICATE` PEM blocks are read).

use base64::Engine;
use sha2::{Digest, Sha256};

/// Environment variable carrying the deployment's generation.
pub const POD_GENERATION_ENV: &str = "KEYRACK_POD_GENERATION";
const POD_GENERATION_LIMIT: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub struct LeafRecord {
    /// Lowercase hex SHA-256 of the leaf certificate's DER encoding.
    pub sha256: String,
    /// RFC 3339 UTC `notAfter` of the same DER, or `unparsed`.
    pub not_after: String,
}

/// A leaf observed at a load site, emitted only once its TLS configuration is built.
#[must_use = "emit the record after the TLS configuration is built"]
pub struct LoadedLeaf {
    role: &'static str,
    leaf: Option<LeafRecord>,
}

/// Observe the exact certificate bytes read at a load site. Logs nothing.
pub fn observe(role: &'static str, pem: &[u8]) -> LoadedLeaf {
    LoadedLeaf {
        role,
        leaf: leaf_record(pem),
    }
}

impl LoadedLeaf {
    /// SHA-256 of the observed leaf DER, if it was readable.
    pub fn sha256(&self) -> Option<&str> {
        self.leaf.as_ref().map(|leaf| leaf.sha256.as_str())
    }

    /// Emit the record. Call only after the TLS configuration was built.
    pub fn emit(self) {
        let generation = pod_generation(std::env::var(POD_GENERATION_ENV));
        if let Some(leaf) = self.leaf {
            tracing::info!(
                certificate_role = self.role,
                leaf_sha256 = %leaf.sha256,
                not_after = %leaf.not_after,
                pod_generation = %generation,
                "TLS leaf built into TLS configuration"
            );
        } else {
            tracing::warn!(
                certificate_role = self.role,
                pod_generation = %generation,
                "TLS configuration built but its leaf is not readable for readback"
            );
        }
    }
}

/// Describe the first `CERTIFICATE` block (the leaf); hash and expiry share one DER.
pub fn leaf_record(pem: &[u8]) -> Option<LeafRecord> {
    let der = first_certificate_der(pem)?;
    Some(LeafRecord {
        sha256: format!("{:x}", Sha256::digest(&der)),
        not_after: not_after(&der).unwrap_or_else(|| "unparsed".into()),
    })
}

/// Decode the first `CERTIFICATE` PEM block. Other block types are never decoded.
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

/// Missing and invalid values are reported distinctly; only bounded printable text is logged.
fn pod_generation(value: Result<String, std::env::VarError>) -> String {
    match value {
        Ok(v)
            if !v.is_empty()
                && v.len() <= POD_GENERATION_LIMIT
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b)) =>
        {
            v
        }
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => "invalid".into(),
        Err(std::env::VarError::NotPresent) => "unset".into(),
    }
}

/// Read one DER TLV header inside `[at, limit)`; return (tag, content start, content end).
/// The element must end within its parent container.
fn tlv(der: &[u8], at: usize, limit: usize) -> Option<(u8, usize, usize)> {
    if at >= limit || limit > der.len() {
        return None;
    }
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
    (end <= limit).then_some((tag, start, end))
}

/// `Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL,
/// serialNumber, signature, issuer, validity SEQUENCE { notBefore, notAfter } ... } ... }`
/// Every element is bounded by its parent; the certificate must span the whole DER.
fn not_after(der: &[u8]) -> Option<String> {
    let (0x30, cert_start, cert_end) = tlv(der, 0, der.len())? else {
        return None;
    };
    if cert_end != der.len() {
        return None;
    }
    let (0x30, tbs_start, tbs_end) = tlv(der, cert_start, cert_end)? else {
        return None;
    };
    let mut at = tbs_start;
    if tlv(der, at, tbs_end)?.0 == 0xa0 {
        at = tlv(der, at, tbs_end)?.2;
    }
    for _ in 0..3 {
        at = tlv(der, at, tbs_end)?.2; // `serialNumber`, `signature`, `issuer`
    }
    let (0x30, validity_start, validity_end) = tlv(der, at, tbs_end)? else {
        return None;
    };
    let not_before_end = tlv(der, validity_start, validity_end)?.2;
    let (tag, start, end) = tlv(der, not_before_end, validity_end)?;
    if end != validity_end {
        return None;
    }
    time(tag, &der[start..end])
}

/// `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`), as RFC 5280
/// requires; the calendar date and time of day must be valid.
fn time(tag: u8, bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest): (i32, &str) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy: i32 = digits[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        (0x18, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let part = |i: usize| rest[i..i + 2].parse::<u32>().ok();
    let moment = chrono::NaiveDate::from_ymd_opt(year, part(0)?, part(2)?)?.and_hms_opt(
        part(4)?,
        part(6)?,
        part(8)?,
    )?;
    Some(moment.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Test-only log capture for readback boundary tests.
#[cfg(test)]
pub(crate) mod capture {
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    pub(crate) struct Capture(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl Capture {
        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Capture this thread's events until the guard drops.
    pub(crate) fn start() -> (Capture, tracing::subscriber::DefaultGuard) {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        (capture, tracing::subscriber::set_default(subscriber))
    }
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

    fn validity(not_after: (u8, &str)) -> Vec<u8> {
        let mut validity = tlv_bytes(0x17, b"250101000000Z");
        validity.extend(tlv_bytes(not_after.0, not_after.1.as_bytes()));
        validity
    }

    /// Minimal structurally valid certificate DER around the given validity content.
    fn cert_with_validity(validity_content: &[u8], versioned: bool, padding: usize) -> Vec<u8> {
        let mut tbs = Vec::new();
        if versioned {
            tbs.extend(tlv_bytes(0xa0, &tlv_bytes(0x02, &[2])));
        }
        tbs.extend(tlv_bytes(0x02, &[1]));
        tbs.extend(tlv_bytes(0x30, &[]));
        tbs.extend(tlv_bytes(0x30, &vec![0x05; padding]));
        tbs.extend(tlv_bytes(0x30, validity_content));
        let mut body = tlv_bytes(0x30, &tbs);
        body.extend(tlv_bytes(0x30, &[]));
        body.extend(tlv_bytes(0x03, &[0]));
        tlv_bytes(0x30, &body)
    }

    fn cert(not_after: (u8, &str), versioned: bool, padding: usize) -> Vec<u8> {
        cert_with_validity(&validity(not_after), versioned, padding)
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
    fn matches_a_real_certificate() {
        let mut params = rcgen::CertificateParams::new(vec!["keyrack.test".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2031, 5, 6);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let record = leaf_record(cert.pem().as_bytes()).unwrap();
        assert_eq!(record.sha256, format!("{:x}", Sha256::digest(cert.der())));
        assert_eq!(record.not_after, "2031-05-06T00:00:00Z");
    }

    fn write_client_identity(dir: &std::path::Path) -> (String, String) {
        let params = rcgen::CertificateParams::new(vec!["pdp-client.test".into()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(dir.join("client.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("client.key"), key.serialize_pem()).unwrap();
        std::fs::write(dir.join("bad.key"), b"not a key").unwrap();
        (
            dir.join("client.pem").to_str().unwrap().to_owned(),
            format!("{:x}", Sha256::digest(cert.der())),
        )
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("keyrack-readback-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn http_pdp_client_emits_only_after_the_client_is_built() {
        let dir = temp_dir("http");
        let (cert, expected) = write_client_identity(&dir);
        let bad = dir.join("bad.key");
        let good = dir.join("client.key");
        let build = |key: &std::path::Path| {
            crate::pdp_http::HttpPdpClient::new(
                "https://pdp.invalid/",
                std::time::Duration::from_secs(1),
                None,
                Some(&cert),
                Some(key.to_str().unwrap()),
            )
        };

        let (logs, guard) = capture::start();
        assert!(build(&bad).is_err());
        drop(guard);
        assert!(!logs.text().contains("TLS leaf built"), "{}", logs.text());

        let (logs, guard) = capture::start();
        assert!(build(&good).is_ok());
        drop(guard);
        let text = logs.text();
        assert_eq!(
            text.matches("TLS leaf built into TLS configuration")
                .count(),
            1,
            "{text}"
        );
        assert!(text.contains("certificate_role=\"pdp_client\""), "{text}");
        assert!(text.contains(&format!("leaf_sha256={expected}")), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn grpc_pdp_client_emits_nothing_before_its_tls_configuration_is_built() {
        let dir = temp_dir("grpc");
        let (cert, _) = write_client_identity(&dir);
        let good = dir.join("client.key");
        let (logs, guard) = capture::start();
        let client = crate::pdp_grpc::GrpcPdpClient::new(
            "https://pdp.invalid:1",
            std::time::Duration::from_secs(1),
            None,
            Some(&cert),
            Some(good.to_str().unwrap()),
        );
        drop(guard);
        assert!(client.is_ok());
        assert!(!logs.text().contains("TLS leaf built"), "{}", logs.text());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_non_certificate_blocks() {
        // A non-certificate PEM block before the leaf must be skipped.
        let leaf = cert((0x17, "270101000000Z"), true, 0);
        let mut bundle = b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n".to_vec();
        bundle.extend(pem(&leaf));
        let record = leaf_record(&bundle).unwrap();
        assert_eq!(record.sha256, format!("{:x}", Sha256::digest(&leaf)));
    }

    #[test]
    fn rejects_invalid_calendar_values() {
        for value in [
            "271315120000Z", // month 13
            "270230120000Z", // 30 February
            "270315240000Z", // hour 24
            "270315126000Z", // minute 60
            "270315120060Z", // second 60
            "27031512000Z",  // short
        ] {
            let der = cert((0x17, value), true, 0);
            assert_eq!(
                leaf_record(&pem(&der)).unwrap().not_after,
                "unparsed",
                "{value}"
            );
        }
        let der = cert((0x04, "270315120000Z"), true, 0); // not a time type
        assert_eq!(leaf_record(&pem(&der)).unwrap().not_after, "unparsed");
    }

    #[test]
    fn elements_must_stay_inside_their_parent() {
        // notAfter claims more bytes than the validity container holds.
        let mut inner = validity((0x17, "270315120000Z"));
        let last = inner.len() - 14;
        inner[last] = 0x30;
        let der = cert_with_validity(&inner, true, 0);
        assert_eq!(leaf_record(&pem(&der)).unwrap().not_after, "unparsed");
        // Extra element after notAfter inside validity.
        let mut extra = validity((0x17, "270315120000Z"));
        extra.extend(tlv_bytes(0x05, &[]));
        let der = cert_with_validity(&extra, true, 0);
        assert_eq!(leaf_record(&pem(&der)).unwrap().not_after, "unparsed");
        // Trailing bytes after the certificate.
        let mut trailing = cert((0x17, "270315120000Z"), true, 0);
        trailing.push(0);
        assert_eq!(not_after(&trailing), None);
    }

    #[test]
    fn malformed_input_never_panics() {
        assert_eq!(leaf_record(b"not a pem"), None);
        let mut truncated = cert((0x17, "270315120000Z"), true, 0);
        truncated.truncate(20);
        assert_eq!(leaf_record(&pem(&truncated)).unwrap().not_after, "unparsed");
        let full = cert((0x18, "20510101000000Z"), true, 0);
        for cut in 0..full.len() {
            let _ = not_after(&full[..cut]);
        }
        assert_eq!(not_after(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn pod_generation_distinguishes_missing_and_invalid() {
        use std::env::VarError;
        assert_eq!(pod_generation(Err(VarError::NotPresent)), "unset");
        assert_eq!(
            pod_generation(Err(VarError::NotUnicode(std::ffi::OsString::new()))),
            "invalid"
        );
        assert_eq!(pod_generation(Ok("7".into())), "7");
        assert_eq!(pod_generation(Ok("rs-5d9c8:3".into())), "rs-5d9c8:3");
        assert_eq!(pod_generation(Ok(String::new())), "invalid");
        assert_eq!(pod_generation(Ok("a\nb".into())), "invalid");
        assert_eq!(pod_generation(Ok("x".repeat(129))), "invalid");
    }

    #[test]
    fn observe_holds_no_reference_to_the_input() {
        let mut bytes = pem(&cert((0x17, "270315120000Z"), true, 0));
        let leaf = observe("test_role", &bytes);
        bytes.extend_from_slice(b"\nappended after observation\n");
        assert_eq!(
            leaf.leaf.as_ref().unwrap().not_after,
            "2027-03-15T12:00:00Z"
        );
        leaf.emit();
    }
}
