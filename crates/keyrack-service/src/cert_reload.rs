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
//! The watcher reads the certificate file once when it is created, before the
//! gRPC server builds its TLS configuration, and keeps that leaf as the
//! *startup disk observation* (`startup_disk_leaf_sha256`). It is not a readback
//! of the built server; the `TLS leaf built into TLS configuration` record is.
//!
//! When the file's modification time changes, the watcher reads the
//! certificate and compares its leaf with the startup observation:
//! - a different leaf is reported as needing a restart to be used, because
//!   `tonic`'s `ServerTlsConfig` cannot swap credentials on a running listener;
//! - the startup leaf again is reported as needing no restart.
//!
//! Certificate metadata is reported whether or not the key file can be read.
//! New bytes are still broadcast on the `watch` channel for a future consumer
//! when both files are readable.

use std::time::{Duration, SystemTime};
use tokio::sync::watch;

use crate::tls_readback::leaf_record;

/// PEM certificate and private key bytes broadcast on change.
pub type TlsMaterial = (Vec<u8>, Vec<u8>);

/// How an on-disk leaf relates to the leaf observed on disk at startup.
#[derive(Debug, PartialEq, Eq)]
enum DiskObservation {
    /// Same leaf as at startup: nothing to restart for.
    MatchesStartup,
    /// A different leaf: only a restart would use it.
    DiffersFromStartup,
    /// The certificate could not be read or decoded.
    Unreadable,
}

fn classify(startup: Option<&str>, disk: Option<&str>) -> DiskObservation {
    match (startup, disk) {
        (_, None) => DiskObservation::Unreadable,
        (Some(startup), Some(disk)) if startup == disk => DiskObservation::MatchesStartup,
        _ => DiskObservation::DiffersFromStartup,
    }
}

pub struct CertReloader {
    cert_path: String,
    key_path: String,
    tx: watch::Sender<TlsMaterial>,
    /// Modification time and leaf hash of the certificate file read at startup.
    baseline_modified: Option<SystemTime>,
    startup_disk_sha256: Option<String>,
}

impl CertReloader {
    pub fn new(cert_path: &str, key_path: &str) -> (Self, watch::Receiver<TlsMaterial>) {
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
                baseline_modified,
                startup_disk_sha256,
            },
            rx,
        )
    }

    pub async fn watch_loop(self, interval: Duration) {
        let startup = self.startup_disk_sha256.as_deref();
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
                let disk_not_after = on_disk
                    .as_ref()
                    .map_or("unreadable", |leaf| leaf.not_after.as_str());
                let startup_field = startup.unwrap_or("unreadable");
                match classify(startup, disk_sha256.as_deref()) {
                    DiskObservation::DiffersFromStartup => tracing::warn!(
                        disk_leaf_sha256 = disk_sha256.as_deref().unwrap_or("unreadable"),
                        disk_not_after,
                        startup_disk_leaf_sha256 = startup_field,
                        "TLS server certificate on disk differs from the leaf observed at \
                         startup; a restart is needed to use it"
                    ),
                    DiskObservation::MatchesStartup => tracing::info!(
                        disk_leaf_sha256 = disk_sha256.as_deref().unwrap_or("unreadable"),
                        disk_not_after,
                        startup_disk_leaf_sha256 = startup_field,
                        "TLS server certificate on disk matches the leaf observed at startup; \
                         no restart needed for it"
                    ),
                    DiskObservation::Unreadable => tracing::warn!(
                        startup_disk_leaf_sha256 = startup_field,
                        "TLS server certificate changed on disk but could not be read"
                    ),
                }
                last_observed = disk_sha256;
            }
            if let (Some(cert), Ok(key)) = (cert, tokio::fs::read(&self.key_path).await) {
                let _ = self.tx.send((cert, key));
            } else {
                tracing::debug!("TLS material not broadcast: certificate or key unreadable");
            }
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
    fn classifies_disk_leaf_against_the_startup_observation() {
        assert_eq!(
            classify(Some("a"), Some("a")),
            DiskObservation::MatchesStartup
        );
        assert_eq!(
            classify(Some("a"), Some("b")),
            DiskObservation::DiffersFromStartup
        );
        assert_eq!(
            classify(None, Some("b")),
            DiskObservation::DiffersFromStartup
        );
        assert_eq!(classify(Some("a"), None), DiskObservation::Unreadable);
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

    #[tokio::test]
    async fn reports_restart_only_for_a_different_leaf_and_independently_of_the_key() {
        let dir = std::env::temp_dir().join(format!("keyrack-cert-diff-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("tls.crt"), dir.join("tls.key"));
        let first = pem("first.test");
        let second = pem("second.test");
        let second_sha = leaf_record(&second).unwrap().sha256;
        std::fs::write(&cert_path, &first).unwrap();
        std::fs::write(&key_path, b"not read for readback").unwrap();
        let (logs, guard) = crate::tls_readback::capture::start();
        let (watcher, _rx) =
            CertReloader::new(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        let task = tokio::spawn(watcher.watch_loop(Duration::from_millis(10)));

        // A different leaf, with the key file gone: still reported, as needing a restart.
        std::fs::remove_file(&key_path).unwrap();
        std::fs::write(&cert_path, &second).unwrap();
        set_mtime(&cert_path, 5);
        settle().await;
        let text = logs.text();
        assert!(text.contains("a restart is needed to use it"), "{text}");
        assert!(
            text.contains(&format!("disk_leaf_sha256=\"{second_sha}\"")),
            "{text}"
        );

        // Back to the startup leaf: reported as needing no restart.
        std::fs::write(&cert_path, &first).unwrap();
        set_mtime(&cert_path, 10);
        settle().await;
        let text = logs.text();
        assert!(text.contains("no restart needed for it"), "{text}");
        assert_eq!(
            text.matches("a restart is needed to use it").count(),
            1,
            "{text}"
        );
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
        let (watcher, mut rx) =
            CertReloader::new(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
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
