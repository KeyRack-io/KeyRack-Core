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

//! Polling watcher that reports TLS server certificate changes on disk.
//!
//! Restart necessity is judged only against the leaf the gRPC server actually
//! built its TLS configuration from ([`BuiltLeaf`], set after a successful
//! build). When the file's modification time changes, the watcher reads the
//! certificate and compares its leaf with that built leaf:
//! - a different leaf is reported as needing a restart to be used, because
//!   `tonic`'s `ServerTlsConfig` cannot swap credentials on a running listener;
//! - the built leaf again is reported as needing no restart;
//! - while the built leaf is unavailable to the watcher, a change is reported
//!   with the initial disk observation alongside and restart necessity unknown.
//!
//! Reporting is event-only: a report is emitted when the file's modification
//! time and leaf digest change. A report made while the built leaf was
//! unavailable is not re-issued when it becomes available; the next disk change
//! is classified against the built leaf. Each report reads the built leaf once
//! and uses that single value for both its classification and its fields.
//!
//! Certificate metadata is reported whether or not the key file can be read.
//! New bytes are still broadcast on the `watch` channel for a future consumer
//! when both files are readable.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};
use tokio::sync::watch;

use crate::tls_readback::leaf_record;

/// PEM certificate and private key bytes broadcast on change.
pub type TlsMaterial = (Vec<u8>, Vec<u8>);

/// The leaf SHA-256 of the server's successfully built TLS configuration.
#[derive(Clone, Default)]
pub struct BuiltLeaf(Arc<OnceLock<String>>);

impl BuiltLeaf {
    /// Record the built leaf. Only the first value is kept.
    pub fn set(&self, sha256: &str) {
        let _ = self.0.set(sha256.to_owned());
    }

    fn get(&self) -> Option<&str> {
        self.0.get().map(String::as_str)
    }
}

/// How an on-disk leaf relates to the built leaf.
#[derive(Debug, PartialEq, Eq)]
enum DiskObservation {
    /// Same leaf as the built configuration: nothing to restart for.
    MatchesBuilt,
    /// A different leaf than the built configuration: only a restart uses it.
    DiffersFromBuilt,
    /// The built leaf is unavailable to the watcher, so restart necessity is unknown.
    BuiltUnknown,
    /// The certificate could not be read or decoded.
    Unreadable,
}

fn classify(built: Option<&str>, disk: Option<&str>) -> DiskObservation {
    match (built, disk) {
        (_, None) => DiskObservation::Unreadable,
        (None, Some(_)) => DiskObservation::BuiltUnknown,
        (Some(built), Some(disk)) if built == disk => DiskObservation::MatchesBuilt,
        (Some(_), Some(_)) => DiskObservation::DiffersFromBuilt,
    }
}

pub struct CertReloader {
    cert_path: String,
    key_path: String,
    tx: watch::Sender<TlsMaterial>,
    built: BuiltLeaf,
    /// Modification time and leaf hash of the certificate file read at startup.
    baseline_modified: Option<SystemTime>,
    startup_disk_sha256: Option<String>,
}

impl CertReloader {
    pub fn new(
        cert_path: &str,
        key_path: &str,
        built: BuiltLeaf,
    ) -> (Self, watch::Receiver<TlsMaterial>) {
        let cert = std::fs::read(cert_path).unwrap_or_default();
        let key = std::fs::read(key_path).unwrap_or_default();
        let baseline_modified = std::fs::metadata(cert_path)
            .and_then(|meta| std::fs::Metadata::modified(&meta))
            .ok();
        let startup_disk_sha256 = leaf_record(&cert).map(|leaf| leaf.sha256);
        let (tx, rx) = watch::channel((cert, key));
        (
            Self {
                cert_path: cert_path.into(),
                key_path: key_path.into(),
                tx,
                built,
                baseline_modified,
                startup_disk_sha256,
            },
            rx,
        )
    }

    pub async fn watch_loop(self, interval: Duration) {
        let mut last_modified = self.baseline_modified;
        let mut last_observed = self.startup_disk_sha256.clone();
        loop {
            tokio::time::sleep(interval).await;
            let Ok(modified) = tokio::fs::metadata(&self.cert_path)
                .await
                .and_then(|meta| std::fs::Metadata::modified(&meta))
            else {
                continue;
            };
            if last_modified == Some(modified) {
                continue;
            }
            last_modified = Some(modified);
            let cert = tokio::fs::read(&self.cert_path).await.ok();
            let on_disk = cert.as_deref().and_then(leaf_record);
            let disk_sha256 = on_disk.as_ref().map(|leaf| leaf.sha256.clone());
            if disk_sha256 != last_observed {
                self.report(on_disk.as_ref());
                last_observed = disk_sha256;
            }
            if let (Some(cert), Ok(key)) = (cert, tokio::fs::read(&self.key_path).await) {
                let _ = self.tx.send((cert, key));
            } else {
                tracing::debug!("TLS material not broadcast: certificate or key unreadable");
            }
        }
    }

    fn report(&self, on_disk: Option<&crate::tls_readback::LeafRecord>) {
        let disk_sha256 = on_disk.map(|leaf| leaf.sha256.as_str());
        let disk_leaf_sha256 = disk_sha256.unwrap_or("unreadable");
        let disk_not_after = on_disk.map_or("unreadable", |leaf| leaf.not_after.as_str());
        // One read of the built leaf decides the event and fills its fields.
        let built = self.built.get();
        let built_leaf_sha256 = built.unwrap_or("unavailable");
        let startup_disk_leaf_sha256 = self.startup_disk_sha256.as_deref().unwrap_or("unreadable");
        match classify(built, disk_sha256) {
            DiskObservation::DiffersFromBuilt => tracing::warn!(
                disk_leaf_sha256,
                disk_not_after,
                built_leaf_sha256,
                "TLS server certificate on disk differs from the leaf the server was built \
                 with; a restart is needed to use it"
            ),
            DiskObservation::MatchesBuilt => tracing::info!(
                disk_leaf_sha256,
                disk_not_after,
                built_leaf_sha256,
                "TLS server certificate on disk matches the leaf the server was built with; \
                 no restart needed for it"
            ),
            DiskObservation::BuiltUnknown => tracing::info!(
                disk_leaf_sha256,
                disk_not_after,
                startup_disk_leaf_sha256,
                "TLS server certificate file changed on disk; the built server leaf is \
                 unavailable to this watcher, so restart necessity is unknown"
            ),
            DiskObservation::Unreadable => tracing::warn!(
                built_leaf_sha256,
                "TLS server certificate changed on disk but could not be read"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem(name: &str) -> Vec<u8> {
        let params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem().into_bytes()
    }

    #[test]
    fn classifies_disk_leaf_against_the_built_leaf() {
        assert_eq!(
            classify(Some("a"), Some("a")),
            DiskObservation::MatchesBuilt
        );
        assert_eq!(
            classify(Some("a"), Some("b")),
            DiskObservation::DiffersFromBuilt
        );
        assert_eq!(classify(None, Some("b")), DiskObservation::BuiltUnknown);
        assert_eq!(classify(Some("a"), None), DiskObservation::Unreadable);
        assert_eq!(classify(None, None), DiskObservation::Unreadable);
    }

    fn set_mtime(path: &std::path::Path, seconds_ahead: u64) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(seconds_ahead))
            .unwrap();
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    /// The single log line that carries `message`, so fields are bound to one event.
    fn event_line(text: &str, message: &str) -> String {
        let lines: Vec<&str> = text.lines().filter(|line| line.contains(message)).collect();
        assert_eq!(lines.len(), 1, "expected one '{message}' event in:\n{text}");
        lines[0].to_owned()
    }

    #[tokio::test]
    async fn restart_necessity_is_judged_only_against_the_built_leaf() {
        let dir = std::env::temp_dir().join(format!("keyrack-cert-diff-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("tls.crt"), dir.join("tls.key"));
        // The startup disk leaf (A) and the built leaf (B) differ, as when the file
        // is replaced between the watcher's first read and the server build.
        let (startup_pem, built_pem, other_pem) = (pem("a.test"), pem("b.test"), pem("c.test"));
        let sha = |pem: &[u8]| leaf_record(pem).unwrap().sha256;
        let (startup_sha, built_sha, other_sha) =
            (sha(&startup_pem), sha(&built_pem), sha(&other_pem));
        std::fs::write(&cert_path, &startup_pem).unwrap();
        std::fs::write(&key_path, b"not read for readback").unwrap();
        let (logs, guard) = crate::tls_readback::capture::start();
        let built = BuiltLeaf::default();
        let (watcher, _rx) = CertReloader::new(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
            built.clone(),
        );
        let task = tokio::spawn(watcher.watch_loop(Duration::from_millis(10)));

        // Built leaf unavailable: restart necessity unknown, never a restart claim.
        std::fs::write(&cert_path, &other_pem).unwrap();
        set_mtime(&cert_path, 5);
        settle().await;
        let line = event_line(&logs.text(), "restart necessity is unknown");
        assert!(
            line.contains(&format!("disk_leaf_sha256=\"{other_sha}\"")),
            "{line}"
        );
        assert!(
            line.contains(&format!("startup_disk_leaf_sha256=\"{startup_sha}\"")),
            "{line}"
        );

        // Built from B; the key file is gone. B on disk needs no restart ...
        built.set(&built_sha);
        std::fs::remove_file(&key_path).unwrap();
        std::fs::write(&cert_path, &built_pem).unwrap();
        set_mtime(&cert_path, 10);
        settle().await;
        let line = event_line(&logs.text(), "no restart needed for it");
        assert!(
            line.contains(&format!("disk_leaf_sha256=\"{built_sha}\"")),
            "{line}"
        );
        assert!(
            line.contains(&format!("built_leaf_sha256=\"{built_sha}\"")),
            "{line}"
        );

        // ... and A, the startup disk leaf, differs from the built B: restart needed.
        std::fs::write(&cert_path, &startup_pem).unwrap();
        set_mtime(&cert_path, 15);
        settle().await;
        let text = logs.text();
        let line = event_line(&text, "a restart is needed to use it");
        assert!(
            line.contains(&format!("disk_leaf_sha256=\"{startup_sha}\"")),
            "{line}"
        );
        assert!(
            line.contains(&format!("built_leaf_sha256=\"{built_sha}\"")),
            "{line}"
        );
        assert!(!text.contains("unavailable\""), "{text}");
        task.abort();
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn broadcasts_only_after_an_actual_change_on_disk() {
        let dir = std::env::temp_dir().join(format!("keyrack-cert-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("tls.crt"), dir.join("tls.key"));
        std::fs::write(&cert_path, pem("first.test")).unwrap();
        std::fs::write(&key_path, b"not read for readback").unwrap();
        let (watcher, mut rx) = CertReloader::new(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
            BuiltLeaf::default(),
        );
        let task = tokio::spawn(watcher.watch_loop(Duration::from_millis(10)));

        // An unchanged file is not reported: no epoch-baseline false positive.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!rx.has_changed().unwrap());

        let renewed = pem("second.test");
        std::fs::write(&cert_path, &renewed).unwrap();
        set_mtime(&cert_path, 5);
        tokio::time::timeout(Duration::from_secs(5), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.borrow().0, renewed);
        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
