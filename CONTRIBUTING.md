# Contributing to KeyRack

Thank you for your interest in contributing to KeyRack.

## How to contribute

### Reporting bugs

Open an issue with:
- Steps to reproduce
- Expected vs actual behavior
- KeyRack version and environment (OS, Rust version, storage backend)

### Security vulnerabilities

**Do not open a public issue.** See [SECURITY.md](SECURITY.md) for
the disclosure process.

### Feature requests

Open an issue describing:
- The problem you're trying to solve
- Your proposed solution (if any)
- Whether this affects the core library, service, or a specific crate

### Pull requests

1. Fork the repository
2. Create a feature branch from `main`
3. Make your changes
4. Run the test suite: `cargo test --workspace`
5. Run clippy: `cargo clippy --workspace -- -D warnings`
6. Submit a pull request

For large changes, open an issue first to discuss the approach.

## Development setup

### Prerequisites

- Rust: the toolchain pinned in `rust-toolchain.toml` (currently 1.98);
  `rustup` installs it on the first build
- Protobuf compiler (`protoc`)
- Docker (for E2E tests)
- Optional: SoftHSM2 (for PKCS#11 tests)

### Git hooks

Install the project's pre-commit hook (blocks commits that introduce forbidden
partner references into the FOSS tree):

```bash
./scripts/install-hooks.sh
```

### Building

```bash
cargo build --workspace
cargo test --workspace
```

### Running with Docker

```bash
# Full E2E test suite (includes SoftHSM)
./scripts/e2e-docker.sh

# Quick mode (skip property tests)
./scripts/e2e-docker.sh --quick

# Clippy lint
./scripts/e2e-docker.sh --clippy
```

### Project structure

Each crate under `crates/` has a focused responsibility:

- **keyrack-core** — the foundation: types, traits, providers, canonicalization, audit.
  Changes here affect everything downstream.
- **keyrack-service** — the gRPC/REST server. Most feature work happens here.
- **keyrack-cedar-pdp** — standalone Cedar PDP. Small surface area.
- **keyrack-cli** — CLI tools. Operates against a running service.
- Storage crates (**keyrack-sqlite**, **keyrack-postgres**) — implement `StorageBackend`.
- Provider crates (**keyrack-pkcs11**, **keyrack-kmip**) — implement `CryptoProvider`.

## Code style

- Follow existing patterns in the codebase
- Use `#[must_use]` on builder methods and pure functions
- Wrap sensitive data in `Sensitive<T>` — never log plaintext
- Every key-operation RPC must go through `ops::execute` (PDP + audit enforcement)
- No `unsafe` code (workspace-wide `#![forbid(unsafe_code)]`)
- Comments should explain *why*, not *what*

## Testing

- Unit tests in each module (`#[cfg(test)]`)
- Integration tests in `crates/keyrack-service/tests/`
- Property tests via `proptest` for canonicalization and LID derivation
- E2E tests in Docker with SoftHSM (PKCS#11) and PostgreSQL

## Keeping public claims true

A statement in the README, in `docs/` or on the site is a claim about the
code. We keep each claim tied to a test, or we remove it. When a claim turns
out to be false, the fix we prefer is to make the code match it; narrowing or
deleting the sentence is the fallback.

### What CI checks

The "Release documentation and SDK contract" workflow runs these tests on
every pull request:

- `crates/keyrack-core/tests/doc_claims.rs` scans the Markdown, MDX, Astro
  and HTML files in the repository (except `CHANGELOG.md`):
  - retired claims fail by name: for example `FIPS_ACHIEVEMENT`,
    `WASM_EXPORT` and `KEY_EXPORT_BOUND`;
  - a sentence saying authorization or audit covers "every" operation,
    request or handler fails (`EVERY_OPERATION`). It passes only when the
    same section states the exceptions;
  - keyless audit-integrity claims must state their bounds: a full rewrite
    can recompute the chain, and tail truncation needs an external anchor;
  - Kani harnesses named in the docs must exist and be real proofs;
  - every directory under `demos/` must run in CI, or be marked in the README
    as not run in CI (`DEMO_NOT_IN_CI`).
- `crates/keyrack-service/tests/doc_config_claims.rs` checks that the
  configuration defaults quoted in the docs match `ServiceConfig` in
  `config.rs`.

A guard that can never fail proves nothing. So
`scripts/test-release-doc-controls.py` puts each retired claim back into a
scratch copy of the docs and requires the matching test to fail with its
diagnostic. It then disables each guard in the source and requires the same
input to pass. Run it locally with:

```bash
python3 scripts/test-release-doc-controls.py --output-dir target/proofs/release-docs
```

Two more checks often catch contributors out:

- "Explicit API surface and generated claim" compares the REST and gRPC
  surface with `docs/generated/api-surface-parity.json`. It records a hash of
  every `.proto` file and every `keyrack-service` source file, so after
  changing one, regenerate it with
  `cargo run -p keyrack-surface-contract -- --write` and commit the result.
- "Commit trailers" rejects co-author trailers added by coding tools.

### What the tests do not cover

The rules match wording, not meaning. A false claim in new words passes until
someone writes a rule for it, so reviewers still read documentation changes
against the code. Prose outside this repository is checked only where it runs
these suites itself.

### Adding a rule

1. Add the check to `doc_claims.rs` (or `doc_config_claims.rs` for
   configuration defaults), with a named diagnostic in the failure message.
2. Add a case to `CASES` in `scripts/test-release-doc-controls.py`: the
   sentence that must fail, the test and the diagnostic. If you add a new
   guard, also add its anchor to the guard-reversal list.
3. Run both tests and the control script, then open the pull request.

## License & Contributor License Agreement

KeyRack's core is licensed under **AGPL-3.0-or-later**; the Protocol Buffers
definitions and the high-level `keyrack` client SDK are **Apache-2.0**.

KeyRack is dual-licensed: it is offered both under the AGPL and under separate
commercial terms. To make that sustainable, all contributions require a
**Contributor License Agreement** ([CLA.md](CLA.md)), which grants the Licensor
the right to license your contribution under both the AGPL and commercial
terms. You retain copyright to your contributions.

On your first pull request, the CLA check comments with instructions. Sign by
replying to the pull request with exactly:

```text
I have read the CLA Document and I hereby sign the CLA
```

Your signature is recorded once and covers later pull requests. If you
contribute on behalf of an employer, the employer must agree to the CLA too;
see the CLA for details. Pull requests cannot be merged until the CLA check
passes.
