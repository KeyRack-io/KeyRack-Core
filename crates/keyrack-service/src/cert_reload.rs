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
//! The watcher notices when the server certificate file changes and logs a
//! disk observation: the on-disk leaf's DER SHA-256 and `notAfter` next to the
//! leaf read at startup. It never claims a reload, because none happens:
//! `tonic`'s `ServerTlsConfig` cannot swap credentials on a running listener.
//! Operators must restart (rolling restart where supported) to apply a renewed
//! certificate; the startup `TLS leaf loaded` record then shows the new leaf.
//! New bytes are still broadcast on the `watch` channel for a future consumer.

use std::time::{Duration, SystemTime};
use tokio::sync::watch;

use crate::tls_readback::leaf_record;

/// PEM certificate and private key bytes broadcast on change.
pub type TlsMaterial = (Vec<u8>, Vec<u8>);

pub struct CertReloader {
    cert_path: String,
    key_path: String,
    tx: watch::Sender<TlsMaterial>,
    /// Modification time and leaf hash of the certificate read at startup.
    baseline_modified: Option<SystemTime>,
    loaded_sha256: Option<String>,
}

impl CertReloader {
    pub fn new(cert_path: &str, key_path: &str) -> (Self, watch::Receiver<TlsMaterial>) {
        let cert = std::fs::read(cert_path).unwrap_or_default();
        let key = std::fs::read(key_path).unwrap_or_default();
        let baseline_modified = std::fs::metadata(cert_path)
            .and_then(|meta| std::fs::Metadata::modified(&meta))
            .ok();
        let loaded_sha256 = leaf_record(&cert).map(|leaf| leaf.sha256);
        let (tx, rx) = watch::channel((cert, key));
        (
            Self {
                cert_path: cert_path.into(),
                key_path: key_path.into(),
                tx,
                baseline_modified,
                loaded_sha256,
            },
            rx,
        )
    }

    pub async fn watch_loop(self, interval: Duration) {
        let mut last_modified = self.baseline_modified;
        let mut last_reported = self.loaded_sha256.clone();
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
            let (Ok(cert), Ok(key)) = (
                tokio::fs::read(&self.cert_path).await,
                tokio::fs::read(&self.key_path).await,
            ) else {
                tracing::warn!("TLS server certificate changed on disk but could not be read");
                continue;
            };
            let on_disk = leaf_record(&cert);
            let disk_sha256 = on_disk.as_ref().map(|leaf| leaf.sha256.clone());
            if disk_sha256 != last_reported {
                tracing::warn!(
                    disk_leaf_sha256 = disk_sha256.as_deref().unwrap_or("unreadable"),
                    disk_not_after = on_disk
                        .as_ref()
                        .map_or("unreadable", |leaf| leaf.not_after.as_str()),
                    loaded_leaf_sha256 = self.loaded_sha256.as_deref().unwrap_or("unreadable"),
                    "TLS server certificate on disk differs from the last observed leaf; \
                     not applied until restart"
                );
                last_reported = disk_sha256;
            }
            let _ = self.tx.send((cert, key));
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
        std::fs::File::options()
            .write(true)
            .open(&cert_path)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.borrow().0, renewed);
        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
