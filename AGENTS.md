# AGENTS.md

Guidance for AI coding agents working on **vwctl**: a single-binary Rust CLI and MCP server for Vaultwarden / Bitwarden. Read this before changing code.

## Project overview

- Package and binary: `vwctl` (repo: `taducquang/vwctl`). Library crate `vwctl` plus `src/main.rs`.
- Rust `stable` (pinned by `rust-toolchain.toml`), MSRV 1.88, edition 2021.
- Pure-Rust crypto (RustCrypto crates) and `reqwest` with `rustls-tls-native-roots`. No OpenSSL, no Node.js, no `bw` binary.
- All user-facing text, comments, docs and commit messages are **English only**.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/crypto/` | KDFs (PBKDF2 / Argon2id), `EncString`, key hierarchy, Send and attachment crypto |
| `src/models/` | `api.rs` wire models (same `Cipher` structs hold ciphertext or plaintext), `vault.rs` views and secret masking |
| `src/api/` | `ApiClient` for the Bitwarden / Vaultwarden REST API (auth, ciphers, folders, orgs, sends, attachments, emergency) |
| `src/vault/` | `Vault` service: login/unlock/sync, items, orgs, sends, attachments, audit, import/export, `exec` (secret injection, templates) |
| `src/policy.rs` | `AccessPolicy` guardrails and the JSONL audit log |
| `src/config.rs` | `Settings` (flags + `VW_*` env) and persisted `State` / device id |
| `src/totp.rs`, `src/generator.rs` | RFC 6238 TOTP (+ Steam), password / passphrase generator |
| `src/cli/` | `clap` CLI (`mod.rs` commands, `output.rs` formatting) |
| `src/mcp/` | MCP server (`rmcp`), 34 tools |
| `tests/` | `crypto_tests`, `totp_and_gen_tests`, `integration_tests` (mock server), `e2e_tests` (real binary), `common/mod.rs` (axum mock Vaultwarden) |

## Commands

```bash
cargo clippy --all-targets -- -D warnings   # must be clean
cargo test                                  # unit, crypto, integration, e2e
cargo build --release
```

CI (`.github/workflows/ci.yml`) runs clippy and tests on Linux, Windows and macOS with the **latest stable** Rust, which can be newer than your local toolchain and enforce newer clippy lints. Keep code warning-free.

## Invariants (do not break)

**MCP protocol**
- Never write to `stdout` in MCP mode except protocol messages. Logs go to `stderr` only (`tracing_subscriber` is configured that way in `main.rs`). Do not add `println!` outside the CLI output paths.
- In `src/mcp/mod.rs`, `crate::error::Result` is imported as `VwResult`. The `#[tool_handler]` macro emits a bare `Result<_, McpError>`, so do not shadow `Result` in that module.
- Use `rmcp::model::ServerConfig` (not the deprecated `ServerInfo`). Keep `read_only_hint` / `destructive_hint` annotations accurate for every tool.
- Tool failures are returned as `CallToolResult::error`, not protocol errors, so the model can read them.

**Crypto and protocol**
- Master key stretching is HKDF-**Expand only** (no Extract), with info `enc` / `mac`.
- Send key: HKDF(salt `bitwarden-send`, info `send`, 64 bytes) from the 16-byte key material. Send passwords are hashed client-side with PBKDF2-HMAC-SHA256, 100k iterations, salted with that key material.
- Items use AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC, constant-time verify). Never decrypt before the MAC check.
- Key material types use `Zeroize` / `ZeroizeOnDrop`; wrap secrets in `Zeroizing`. Never log or `Debug`-print secrets.
- Plaintext secrets must never be sent to the server or written to disk. Tests assert this on request bodies.
- Server JSON is normalized with `normalize_keys` (PascalCase to camelCase); models use `#[serde(default)]` and `null_default` to tolerate `null`.

**Access policy (AI safety)**
- Every vault operation must respect `AccessPolicy`: `read_only` (`check_write`), `mask_secrets`, `allow_folders`, `allow_orgs`, `disable_exec` (`check_exec`), and `audit_log`.
- New write operations call `policy.check_write(...)` first and `check_scope` / `visible` for scoped access. New read paths that can reveal secrets must honor `mask_secrets`.
- `item_list` is metadata-only and must stay that way. The audit log must never contain secret values.
- `run_with_secrets` spawns the program directly (no shell), injects secrets as env vars and scrubs injected values from captured output.

## Versioning and releases

- `package.version` in `Cargo.toml` is the single source of truth for `vwctl --version`, the MCP `serverInfo.version` and GitHub Releases.
- Pushing a new `version` to `main` automatically creates tag `v<version>`, builds the 4 platform binaries plus `SHA256SUMS.txt` and publishes a GitHub Release. Pushing a `v*` tag does the same.
- **Do not change `package.version` unless you are intentionally cutting a release.**

## Testing expectations

- Add tests for every new feature or bug fix. Prefer integration tests against the mock in `tests/common/mod.rs`; extend the mock when you add API calls.
- For anything touching secrets, assert plaintext never appears in `mock.all_bodies()` and that policy flags (`read_only`, `mask_secrets`, scope, `disable_exec`) are enforced.
- Crypto changes need reference vectors computed independently (e.g. Python `hashlib` / `hmac`), not just round-trips.
- The project has been tested against a mock only, not a live Vaultwarden server. Keep README caveats accurate and prefer real Vaultwarden behavior over assumptions when you can verify it.

## Conventions

- Errors: use `VwError` (`src/error.rs`); return `Result<T>` from `crate::error`. Prefer specific variants (`Policy`, `NotFound`, `Ambiguous`, `Locked`, ...).
- Item and folder references accept an id or a name; ambiguity is an error that lists ids.
- CLI secrets: avoid adding flags that put passwords on the command line without a prompt / stdin alternative.
- Keep dependencies minimal; the release binary should stay small and fully static-TLS (rustls).
