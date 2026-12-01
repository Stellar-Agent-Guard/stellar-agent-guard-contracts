# SPEC §11 exit-criteria checklist

Use this table top-to-bottom when reviewing a release (or an enforcement-changing PR).
Copy it into the release PR description and fill in the evidence for that revision; the
`Status` column stays `[ ]` until the evidence link exists. Phase-2+ surfaces (SDK,
dashboard) keep their own equivalent tables.

Specification: [SPEC §11](../SPEC.md#11-testnet-proof-plan-scenarios-18-five-proven-three-planned).

## 1. Automated gates (the `ci` job)

| Gate / check | Command | Evidence | Verified by | Status |
|---|---|---|---|---|
| Dependency policy | cargo-deny (`cargo deny check --all-features`) | CI `ci` run URL | CI | [ ] |
| Formatting | `cargo fmt --check` | CI `ci` run URL | Contributor / CI | [ ] |
| Fuzz crate formatting | `cargo fmt --manifest-path fuzz/Cargo.toml -- --check` | CI `ci` run URL | CI | [ ] |
| Unwrap/expect guard | (no local command; see `ci.yml`) | CI `ci` run URL | CI | [ ] |
| Clippy (all + pedantic deny) | `cargo clippy --all-targets --all-features -- -D warnings` | CI `ci` run URL | Contributor / CI | [ ] |
| Unit + integration tests | `cargo test` | CI `ci` run URL; test count in README | Contributor / CI | [ ] |
| Fixture reason vocabulary | `./scripts/check-fixture-vocab.sh` | CI `ci` run URL | CI | [ ] |
| Public API documentation | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` | CI `ci` run URL | CI | [ ] |
| Contract build | `cargo build --release --target wasm32v1-none` | Built `stellar_agent_guard_contracts.wasm` | CI | [ ] |
| WASM size budget | `./scripts/check-wasm-size.sh` | CI `ci` job summary table | CI | [ ] |
| WASM panic/unwrap strings | `bash scripts/check-wasm-panic-strings.sh` | CI `ci` run URL | CI | [ ] |
| README claims | `scripts/verify-readme.sh` | CI `ci` run URL | CI | [ ] |
| Documentation reachability | `scripts/verify-docs-reachability.sh` | CI `ci` run URL | CI | [ ] |
| Enforcement-scope consistency | `scripts/check-enforcement-scope.sh` | CI `ci` run URL | CI | [ ] |
| `agent-tx` format / clippy / tests / build | `cargo {fmt --check,clippy,test,build}` with `--manifest-path tools/agent-tx/Cargo.toml` | CI `ci` run URL | CI | [ ] |
| MSRV | `msrv` job (reads `rust-version` from `Cargo.toml`) | CI `msrv` run URL | CI | [ ] |
| Reproducible WASM | `./scripts/check-wasm-reproducible.sh` | CI `wasm-reproducible` run URL; matching SHA-256 | CI | [ ] |
| PolicyConfig fuzz smoke | `cargo +nightly fuzz run policy_config_deserialization -- -max_total_time=60` | CI `ci` run URL | CI | [ ] |

## 2. Non-CI exit criteria (easy to forget)

| Gate / check | Command / action | Evidence | Verified by | Status |
|---|---|---|---|---|
| Testnet proofs committed | Scenarios 1–5 recorded (and 6–8 when executed) | `tests/fixtures/README.md`, `tests/fixtures/index.json` | Contributor | [ ] |
| Fixture index in sync | `cargo test --test fixtures_index` | Passing test output | Contributor | [ ] |
| README status updated | Manual review of the verification/status section | `README.md`, `tests/fixtures/README.md` | Contributor | [ ] |
| SPEC ↔ README ↔ docs consistent | Manual review of the changed claims | `SPEC.md`, `README.md`, `docs/` | Maintainer | [ ] |
| `main` protection satisfied | `ci` green, branch up to date, one approving review | PR checks page | Maintainer | [ ] |
| Release artifact hash recorded | `sha256sum target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm` | `provenance.txt` written by the release workflow | Maintainer | [ ] |

## 3. Evidence bar

A checked row needs a link, not a memory: a CI run URL, a committed fixture, or a
transaction hash with its emitted event topics. The bar and the fallback rules for
changes that cannot be demonstrated on testnet are in
[SPEC §11.1](../SPEC.md#111-testnet-proof-criteria-and-fallback-rationale).
