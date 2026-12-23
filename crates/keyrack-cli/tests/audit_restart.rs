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

//! The audit hash chain must survive a restart of the service.
//!
//! Each "run" below is what the service builds at start for a file audit log
//! (`build_audit_sink` in keyrack-service): a `FileSink`, the chain head read
//! back from that file, and a chaining or signing decorator continuing from
//! it. Three runs append to one log. The log must verify as one chain with
//! `keyrack audit verify`, and cutting out a whole run must break it.

use keyrack_core::audit::{
    AuditAction, AuditEvent, AuditPrincipal, AuditResource, AuditResult, AuditSigner, AuditSink,
    ChainingAuditSink, EventType, FileSink, SigningAuditSink, CHAIN_GENESIS_HASH,
};
use std::fmt::Write as _;
use std::process::Command;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_keyrack");

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "keyrack-audit-restart-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn event(resource: &str) -> AuditEvent {
    AuditEvent::new(
        EventType::CryptoOperation,
        AuditAction::Encrypt,
        AuditPrincipal {
            id: "user:alice".into(),
            principal_type: "User".into(),
        },
        AuditResource {
            id: resource.into(),
            resource_type: "Key".into(),
        },
        AuditResult::Success,
    )
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

/// One service run: resume the chain from the log, then append `resources`.
fn run(log: &std::path::Path, signing_seed: Option<[u8; 32]>, resources: &[&str]) {
    let file = FileSink::new(log);
    let head = file.resume_chain_head().expect("resume chain head");
    let sink: Box<dyn AuditSink> = match signing_seed {
        Some(seed) => Box::new(SigningAuditSink::new(
            Box::new(file),
            AuditSigner::with_chain_head(ed25519_dalek::SigningKey::from_bytes(&seed), head),
        )),
        None => Box::new(ChainingAuditSink::with_chain_head(Box::new(file), head)),
    };
    block_on(async {
        for resource in resources {
            sink.emit(&event(resource)).await.expect("emit");
        }
    });
}

fn verify(log: &std::path::Path, extra: &[&std::ffi::OsStr]) -> (bool, String) {
    let output = Command::new(CLI_BIN)
        .args(["audit", "verify"])
        .arg(log)
        .args(extra)
        .output()
        .expect("run keyrack audit verify");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// Remove every line whose event names one of `resources`.
fn remove_events(log: &std::path::Path, resources: &[&str]) {
    let text = std::fs::read_to_string(log).expect("read log");
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            !resources
                .iter()
                .any(|r| line.contains(&format!("\"id\":\"{r}\"")))
        })
        .collect();
    assert!(kept.len() < text.lines().count(), "nothing was removed");
    std::fs::write(log, kept.join("\n") + "\n").expect("rewrite log");
}

#[test]
fn an_unsigned_chain_continues_across_restarts_and_a_removed_run_is_detected() {
    let dir = TempDir::new("unsigned");
    let log = dir.path("audit.jsonl");

    run(&log, None, &["run1-a", "run1-b"]);
    run(&log, None, &["run2-a", "run2-b"]);
    run(&log, None, &["run3-a"]);

    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        text.matches(CHAIN_GENESIS_HASH).count(),
        1,
        "only the first event of the log may carry the genesis hash:\n{text}"
    );

    let (ok, out) = verify(&log, &[]);
    assert!(ok, "a log spanning two restarts must verify:\n{out}");
    assert!(out.contains("5/5 events OK"), "unexpected output:\n{out}");

    remove_events(&log, &["run2-a", "run2-b"]);
    let (ok, out) = verify(&log, &[]);
    assert!(!ok, "removing a whole run must fail verification:\n{out}");
    assert!(
        out.contains("hash chain break"),
        "unexpected output:\n{out}"
    );
}

#[test]
fn a_signed_chain_continues_across_restarts_and_verifies_with_the_public_key() {
    let dir = TempDir::new("signed");
    let log = dir.path("audit.jsonl");
    let seed = [7u8; 32];
    let public_hex: String = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        });
    let public_key = dir.path("audit.pub");
    std::fs::write(&public_key, format!("{public_hex}\n")).unwrap();

    run(&log, Some(seed), &["run1-a", "run1-b"]);
    run(&log, Some(seed), &["run2-a"]);
    run(&log, Some(seed), &["run3-a", "run3-b"]);

    let args = [std::ffi::OsStr::new("--public-key"), public_key.as_os_str()];
    let (ok, out) = verify(&log, &args);
    assert!(
        ok,
        "a signed log spanning restarts must verify with the public key:\n{out}"
    );
    assert!(
        out.contains("5/5 events OK") && out.contains("Ed25519 signatures"),
        "unexpected output:\n{out}"
    );

    remove_events(&log, &["run1-a", "run1-b"]);
    let (ok, out) = verify(&log, &args);
    assert!(!ok, "removing the first run must fail verification:\n{out}");
    assert!(
        out.contains("hash chain break"),
        "unexpected output:\n{out}"
    );
}

#[test]
fn a_wrong_public_key_fails_signature_verification() {
    let dir = TempDir::new("wrong-key");
    let log = dir.path("audit.jsonl");
    run(&log, Some([7u8; 32]), &["k1"]);

    let wrong = dir.path("wrong.pub");
    let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key();
    std::fs::write(&wrong, wrong_key.as_bytes()).unwrap();

    let (ok, out) = verify(
        &log,
        &[std::ffi::OsStr::new("--public-key"), wrong.as_os_str()],
    );
    assert!(!ok, "a different public key must not verify:\n{out}");
    assert!(
        out.contains("invalid signature"),
        "unexpected output:\n{out}"
    );
}

#[test]
fn a_damaged_last_line_refuses_to_resume_the_chain() {
    let dir = TempDir::new("torn");
    let log = dir.path("audit.jsonl");
    run(&log, None, &["k1"]);
    let intact = std::fs::read_to_string(&log).unwrap();

    // A write cut short by a crash: no terminating line feed.
    std::fs::write(&log, format!("{intact}{{\"event_id\":\"torn")).unwrap();
    let err = FileSink::new(&log)
        .resume_chain_head()
        .expect_err("a torn tail must not silently start a new chain");
    assert!(
        err.to_string().contains("does not end with a line feed"),
        "unexpected error: {err}"
    );

    // A terminated last line that is not an audit event.
    std::fs::write(&log, format!("{intact}{{\"event_id\":\"torn\n")).unwrap();
    let err = FileSink::new(&log)
        .resume_chain_head()
        .expect_err("a damaged last line must not silently start a new chain");
    assert!(
        err.to_string()
            .contains("refusing to start a new hash chain"),
        "unexpected error: {err}"
    );
}

#[test]
fn a_missing_or_empty_log_starts_at_genesis() {
    let dir = TempDir::new("empty");
    let log = dir.path("audit.jsonl");
    assert_eq!(
        FileSink::new(&log).resume_chain_head().unwrap(),
        CHAIN_GENESIS_HASH
    );
    std::fs::write(&log, "\n\n").unwrap();
    assert_eq!(
        FileSink::new(&log).resume_chain_head().unwrap(),
        CHAIN_GENESIS_HASH
    );
}
