// Copyright 2026 KeyRack Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Keys survive a process restart and a metadata restore when the service runs on
//! durable metadata (SQLite file) and a durable provider (Vault Transit),
//! exercised through the real service binary.
//!
//! The service is killed without a graceful shutdown, as a crashed or evicted
//! pod would be, and started again on the same metadata file. A second case
//! takes an online metadata backup with `VACUUM INTO` while the service runs,
//! keeps working, then starts a fresh service on the restored copy. Keys that
//! existed at backup time must decrypt their old ciphertext; a key created
//! after the backup must be refused by the restored service rather than
//! guessed. That last check marks the boundary a joint backup has to cover:
//! the provider still holds that key's material, but the restored metadata
//! has no record of it.
//!
//! These tests need a live Vault with the Transit engine mounted at `transit`
//! (`VAULT_ADDR`, `VAULT_TOKEN`). `scripts/test-vault-provider.sh` provides
//! one and refuses to pass if any of them is missing.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::net::TcpListener;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SERVICE_BIN: &str = env!("CARGO_BIN_EXE_keyrack-service");

/// One run of the real service binary over a given metadata file.
///
/// Owns the child from spawn onwards: dropping it on any path, including a
/// failed assertion, stops and reaps a still-running child.
struct Service {
    dir: PathBuf,
    run: String,
    child: Child,
    rest: String,
    client: reqwest::Client,
}

impl Service {
    /// Start the binary with SQLite metadata at `db` and the Vault provider.
    async fn start(dir: &Path, db: &Path, run: &str) -> Self {
        let vault_addr = std::env::var("VAULT_ADDR")
            .expect("VAULT_ADDR must point at a Vault with Transit mounted; refusing to skip");
        let vault_token = std::env::var("VAULT_TOKEN").expect("VAULT_TOKEN for the Vault fixture");
        // Hold both reservations until both ports have been selected.
        let rest_listener = TcpListener::bind("127.0.0.1:0").expect("REST port");
        let grpc_listener = TcpListener::bind("127.0.0.1:0").expect("gRPC port");
        let rest_port = rest_listener.local_addr().unwrap().port();
        let grpc_port = grpc_listener.local_addr().unwrap().port();
        let config = json!({
            "grpc_addr": format!("127.0.0.1:{grpc_port}"),
            "rest_addr": format!("127.0.0.1:{rest_port}"),
            "storage": {"type": "sqlite", "path": db},
            "provider": {
                "type": "vault_transit", "vault_addr": vault_addr, "vault_token": vault_token
            },
            "pdp": {"type": "always_allow"},
            "audit": {"type": "file", "path": dir.join(format!("audit-{run}.jsonl"))},
            "authn": {"type": "insecure"}
        });
        let config_path = dir.join(format!("config-{run}.yaml"));
        std::fs::write(&config_path, config.to_string()).expect("write fixture config");
        let stdout = std::fs::File::create(dir.join(format!("stdout-{run}"))).unwrap();
        let stderr = std::fs::File::create(dir.join(format!("stderr-{run}"))).unwrap();
        // Everything that can fail is prepared before the spawn, so the
        // child is owned by `Service` from the moment it exists.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        drop(rest_listener);
        drop(grpc_listener);
        let child = Command::new(SERVICE_BIN)
            .env("KEYRACK_CONFIG", &config_path)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("start real service binary");
        let mut service = Self {
            dir: dir.to_path_buf(),
            run: run.to_owned(),
            child,
            rest: format!("http://127.0.0.1:{rest_port}"),
            client,
        };
        service.await_healthy().await;
        service
    }

    async fn await_healthy(&mut self) {
        let run = self.run.clone();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("service run {run} exited {status}: {}", self.logs());
            }
            if self
                .client
                .get(format!("{}/healthz", self.rest))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        panic!("service run {run} did not become healthy: {}", self.logs());
    }

    fn logs(&self) -> String {
        let run = &self.run;
        format!(
            "{}\n{}",
            std::fs::read_to_string(self.dir.join(format!("stdout-{run}"))).unwrap_or_default(),
            std::fs::read_to_string(self.dir.join(format!("stderr-{run}"))).unwrap_or_default()
        )
    }

    /// Stop without a graceful shutdown, as a crashed or evicted pod would.
    ///
    /// The service must still be running, the SIGKILL must be delivered, and
    /// the reaped status must show termination by that signal: a process that
    /// had already exited cannot stand in for the crash.
    fn kill(mut self) {
        assert!(
            self.child.try_wait().expect("poll service").is_none(),
            "service run {} exited before the crash: {}",
            self.run,
            self.logs()
        );
        self.child
            .kill()
            .expect("deliver SIGKILL to the running service");
        let status = self.child.wait().expect("reap killed service");
        assert_eq!(
            status.signal(),
            Some(9),
            "service run {} must end by SIGKILL, ended with {status}",
            self.run
        );
    }

    async fn create_key(&self) -> String {
        let response = self
            .client
            .post(format!("{}/v1/keys", self.rest))
            .json(&json!({"key_spec": "AES_256", "exportable": false}))
            .send()
            .await
            .expect("create key on the Vault provider");
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, StatusCode::CREATED, "create key: {body}");
        body["lid"].as_str().expect("key LID").to_owned()
    }

    async fn encrypt(&self, key: &str, plaintext: &[u8]) -> String {
        let response = self
            .client
            .post(format!("{}/v1/keys/{key}/actions-encrypt", self.rest))
            .json(&json!({"plaintext": B64.encode(plaintext)}))
            .send()
            .await
            .expect("encrypt request reached real binary");
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert!(status.is_success(), "encrypt: {status} {body}");
        body["ciphertext_blob"]
            .as_str()
            .expect("ciphertext_blob")
            .to_owned()
    }

    /// Decrypt `blob`; `Ok(plaintext)` or `Err(status and body)`.
    async fn decrypt(&self, key: &str, blob: &str) -> Result<Vec<u8>, String> {
        let response = self
            .client
            .post(format!("{}/v1/keys/{key}/actions-decrypt", self.rest))
            .json(&json!({"ciphertext_blob": blob}))
            .send()
            .await
            .expect("decrypt request reached real binary");
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            let plaintext = body["plaintext"].as_str().expect("plaintext field");
            Ok(B64.decode(plaintext).expect("base64 plaintext"))
        } else {
            Err(format!("{status} {body}"))
        }
    }

    async fn key_status(&self, key: &str) -> StatusCode {
        self.client
            .get(format!("{}/v1/keys/{key}", self.rest))
            .send()
            .await
            .expect("key lookup reached real binary")
            .status()
    }
}

impl Drop for Service {
    /// Best-effort teardown, separate from the required crash observation in
    /// [`Service::kill`]: stop and reap a child that is still running.
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// A unique fixture directory, removed on drop.
///
/// Declare it before any [`Service`] that uses it: locals drop in reverse
/// order, so every child is stopped and reaped before its config (which holds
/// the fixture token), metadata and logs are removed.
struct FixtureDir(PathBuf);

impl FixtureDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keyrack-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).expect("create isolated fixture directory");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
#[ignore = "requires live Vault; run by scripts/test-vault-provider.sh"]
async fn keys_survive_a_killed_service_on_sqlite_and_vault() {
    let dir = FixtureDir::new("vault-restart");
    let db = dir.path().join("keyrack.db");

    let first = Service::start(dir.path(), &db, "first").await;
    let key = first.create_key().await;
    let blob = first.encrypt(&key, b"written before the crash").await;
    assert_eq!(
        first.decrypt(&key, &blob).await.expect("positive control"),
        b"written before the crash"
    );
    first.kill();

    let second = Service::start(dir.path(), &db, "second").await;
    assert_eq!(
        second.key_status(&key).await,
        StatusCode::OK,
        "key record must survive the restart"
    );
    assert_eq!(
        second
            .decrypt(&key, &blob)
            .await
            .unwrap_or_else(|e| panic!("pre-crash ciphertext must decrypt after restart: {e}")),
        b"written before the crash"
    );
    let after = second.encrypt(&key, b"written after the restart").await;
    assert_eq!(
        second
            .decrypt(&key, &after)
            .await
            .expect("post-restart round trip"),
        b"written after the restart"
    );
    second.kill();
}

#[tokio::test]
#[ignore = "requires live Vault; run by scripts/test-vault-provider.sh"]
async fn restored_metadata_backup_decrypts_old_ciphertext_and_refuses_later_keys() {
    let dir = FixtureDir::new("vault-restore");
    let db = dir.path().join("keyrack.db");
    let backup = dir.path().join("backup.db");

    let live = Service::start(dir.path(), &db, "live").await;
    let kept = live.create_key().await;
    let kept_blob = live.encrypt(&kept, b"covered by the backup").await;

    // Online backup while the service runs: one consistent snapshot of the
    // metadata, as `sqlite3 keyrack.db ".backup ..."` would take it.
    rusqlite::Connection::open(&db)
        .expect("open live metadata for backup")
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .expect("online metadata backup");

    let later = live.create_key().await;
    let later_blob = live.encrypt(&later, b"after the backup").await;
    live.kill();

    let restored = Service::start(dir.path(), &backup, "restored").await;
    assert_eq!(
        restored
            .decrypt(&kept, &kept_blob)
            .await
            .unwrap_or_else(|e| panic!("key in the backup must decrypt after restore: {e}")),
        b"covered by the backup"
    );
    assert_eq!(
        restored.key_status(&later).await,
        StatusCode::NOT_FOUND,
        "a key created after the backup is unknown to the restored metadata"
    );
    let refusal = restored
        .decrypt(&later, &later_blob)
        .await
        .expect_err("restored service must refuse a key it has no record of");
    println!("post-backup key on restored metadata: {refusal}");
    assert!(
        refusal.starts_with("404") && refusal.contains("KeyNotFound"),
        "post-backup key must be refused as not found, got: {refusal}"
    );
    restored.kill();
}
