# vwctl

**A single-binary Rust CLI and MCP server for [Vaultwarden](https://github.com/dani-garcia/vaultwarden) / Bitwarden, built for humans, scripts and AI agents.**

`vwctl` talks to your server's API directly and does all encryption and decryption locally with pure-Rust crypto. There is no Node.js, no `bw` binary and no runtime to install.

> [!WARNING]
> `vwctl` was developed and tested against an in-process mock of the Vaultwarden API plus independent cryptographic reference vectors. It has **not yet been validated against a live Vaultwarden server**. Try it with a throw-away account before trusting it with your real vault, and report any incompatibility as an issue.

## Why this exists

* **One tool, two interfaces.** Use `vwctl item get ...` in a terminal or CI job, and `vwctl mcp` to give an AI agent (Claude, Cursor, Antigravity, ...) controlled access to the same vault.
* **Built for AI safety.** The MCP server can run read-only, mask every secret, restrict access to specific folders or organizations, disable command execution and write an audit trail. It also lets agents *use* a secret without ever *seeing* it (`run_with_secrets`).
* **Complete Vaultwarden coverage.** Every item type, folders, organizations and collections, members, Sends, attachments, emergency access, TOTP, import / export and a vault health audit.
* **Small and fast.** Native binary, instant start-up, system CA certificates and proxies respected through `rustls` + the platform verifier.

## Features

| Area | What you can do |
| --- | --- |
| **Authentication** | Master-password login with two-factor (authenticator, e-mail, YubiKey OTP), personal API key login, PBKDF2-SHA256 and Argon2id KDFs, automatic token refresh |
| **Sessions** | `bw`-style session key (`VW_SESSION`), `unlock` / `lock` / `logout`, offline mode from the encrypted local cache |
| **Items** | Login, secure note, card, identity and SSH key. Create, edit, trash, restore, delete, move, share, custom fields, password history, per-item keys |
| **Secrets** | `item field`, TOTP / Steam Guard codes, `run` (inject into a process), `env`, `template` rendering |
| **Organizations** | List organizations, collections (create / rename / delete), members (invite / confirm / reinvite / remove), policies |
| **Sends** | Text and file Sends, password protection, update, remove password, receive from a public link |
| **Attachments** | Encrypted upload, download and delete |
| **Emergency access** | List, invite, initiate, approve, reject, delete |
| **Vault tools** | Unencrypted Bitwarden JSON export / import, purge, password and passphrase generator, security audit (weak, reused, insecure and expired credentials) |
| **MCP server** | 34 tools, stdio and Streamable HTTP transports, Bearer auth, read-only / mask / scope / audit guardrails |

## Install

From source (Rust 1.88 or newer):

```bash
git clone https://github.com/taducquang/vwctl.git
cd vwctl
cargo install --path .
```

Prebuilt binaries for Linux, macOS (Apple Silicon and Intel) and Windows, plus a `SHA256SUMS.txt`, are attached to every [GitHub release](https://github.com/taducquang/vwctl/releases).

Releases are automatic: bump `version` in `Cargo.toml` and push to `main` (or push a `v*` tag). CI runs the tests, builds all binaries, creates the `v<version>` tag if it does not exist yet and publishes the release. Pushes that do not change the version never create a release.

## Quick start

```bash
# 1. Log in once. The master password is read from a prompt (or --password-stdin).
vwctl --server https://vault.example.com --email you@example.com login

# The command prints a session key. Export it for later commands:
#   bash/zsh:    export VW_SESSION="..."
#   PowerShell:  $env:VW_SESSION="..."

# 2. Use your vault
vwctl item list --search github
vwctl item field "GitHub" password
vwctl item totp "GitHub"
vwctl item create "New site" --username me --generate-password --uri https://new.example
vwctl run -e DB_PASSWORD="Production DB/password" -- ./deploy.sh
```

Once the server is stored by `login`, you no longer need `--server`. The local state lives in your OS configuration directory (override with `--config-dir` / `VW_CONFIG_DIR`). It contains only data that is already encrypted by the server, plus your user key encrypted with the random session key.

### Logging in with an API key

```bash
export VW_CLIENT_ID="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export VW_CLIENT_SECRET="..."
vwctl --server https://vault.example.com login --api-key
```

The API key authenticates you to the server, but the master password is still required to decrypt the vault.

## Command reference

Global flags: `--server`, `--email`, `--session`, `--insecure` (accept self-signed certificates), `--config-dir`, `--format table|json|raw`, `--offline`.

| Command | Purpose |
| --- | --- |
| `login`, `unlock`, `lock`, `logout`, `status`, `sync` | Session management |
| `item list / search / get / field / totp / create / edit / delete / restore / move / share / trash` | Item operations. `item create` accepts `--type login\|note\|card\|identity\|ssh-key` |
| `folder list / create / rename / delete` | Folders |
| `org list / collections / collection-create / collection-rename / collection-delete / members / invite / confirm / reinvite / remove-member / policies` | Organizations |
| `send list / get / create / edit / delete / remove-password / receive` | Sends |
| `attachment list / add / download / delete` | Attachments |
| `emergency list / invite / delete / initiate / approve / reject` | Emergency access |
| `run`, `env`, `template` | Use secrets without copy and paste |
| `export`, `import`, `purge`, `audit` | Vault maintenance |
| `generate password / passphrase` | Generators |
| `mcp` | Start the MCP server |

Run `vwctl <command> --help` for every option.

### Using secrets safely in scripts

```bash
# Inject fields as environment variables of a single process (no shell involved)
vwctl run -e API_TOKEN="Stripe/api token" -e DB_PASS=prod-db -- ./script.sh

# Inject every field of an item as {ITEM}_{FIELD}
vwctl run -i "prod-db" -- psql        # PROD_DB_USERNAME, PROD_DB_PASSWORD, ...

# Render a config template
cat app.yaml.tpl      # password: {{ vw("prod-db", "password") }}
vwctl template app.yaml.tpl -o app.yaml

# Load variables into the current shell
eval "$(vwctl env prod-db)"
vwctl env prod-db --shell powershell | Invoke-Expression
```

## MCP server for AI agents

`vwctl mcp` speaks the Model Context Protocol over **stdio** by default, or over **Streamable HTTP** when `--http <addr>` (`VW_MCP_HTTP`) is set. It starts instantly and opens the vault lazily on the first vault tool call, so a misconfigured credential never breaks the client's tool discovery.

### Configure the vault credentials

Choose **one** of these ways to give the MCP process access to your vault:

1. **Session key** (recommended): run `vwctl login` once, then pass `VW_SESSION` to the MCP server. The master password never appears in a config file.
2. **Environment credentials**: `VW_SERVER`, `VW_CLIENT_ID`, `VW_CLIENT_SECRET` and `VW_MASTER_PASSWORD` (or `VW_EMAIL` + `VW_MASTER_PASSWORD`). Nothing is persisted to disk.

### Client configuration

Claude Desktop (`claude_desktop_config.json`), Cursor (`.cursor/mcp.json`), Antigravity and most other MCP clients use the same shape:

```json
{
  "mcpServers": {
    "vaultwarden": {
      "command": "vwctl",
      "args": ["mcp", "--mask-secrets", "--allow-folder", "AI"],
      "env": {
        "VW_SESSION": "<session key printed by vwctl login>"
      }
    }
  }
}
```

Claude Code:

```bash
claude mcp add vaultwarden --env VW_SESSION="<session key>" -- vwctl mcp --read-only
```

### Streamable HTTP (remote / multi-client)

To share one MCP endpoint across multiple machines or remote agents, run `vwctl mcp --http` behind TLS (for example, using the included `Dockerfile`):

```bash
export VW_SERVER="https://vault.example.com"
export VW_EMAIL="ai-vault@example.com"
export VW_MASTER_PASSWORD="..."
export VW_MCP_AUTH_TOKEN="<strong random token>"
vwctl mcp --http 0.0.0.0:8080 --allowed-host vault-mcp.example.com --read-only --disable-exec
```

Clients connect to `https://vault-mcp.example.com/mcp` with `Authorization: Bearer <token>` (or `X-API-Key: <token>`). An unauthenticated `GET /health` endpoint is exposed for container healthchecks. Binding to a non-loopback address refuses to start unless `--auth-token` (`VW_MCP_AUTH_TOKEN`) is set (or `--allow-unauthenticated` is passed explicitly).

| Flag | Environment variable | Effect |
| --- | --- | --- |
| `--http <addr>` | `VW_MCP_HTTP` | Serve Streamable HTTP on `<addr>` (e.g. `0.0.0.0:8080`) instead of stdio |
| `--http-path <path>` | `VW_MCP_HTTP_PATH` | Mount path for the MCP endpoint (default `/mcp`) |
| `--auth-token <token>` | `VW_MCP_AUTH_TOKEN` | Require `Authorization: Bearer <token>` or `X-API-Key: <token>` |
| `--allowed-host <host>` | `VW_MCP_ALLOWED_HOSTS` | Allowed `Host` headers (comma-separated, or `*` behind a trusted reverse proxy) |
| `--stateless` | `VW_MCP_STATELESS` | Stateless Streamable HTTP (no `Mcp-Session-Id`; JSON responses preferred) |
| `--allow-unauthenticated` | `VW_MCP_ALLOW_UNAUTHENTICATED` | Allow non-loopback `--http` without `--auth-token` |

### Guardrails

| Flag | Environment variable | Effect |
| --- | --- | --- |
| `--read-only` | `VW_MCP_READ_ONLY` | Every tool that would modify the vault is rejected |
| `--mask-secrets` | `VW_MCP_MASK_SECRETS` | Passwords, TOTP seeds and codes, card numbers and codes, SSN / passport / licence numbers, SSH private keys, hidden fields, Send text and secure-note contents are replaced with `********`. Exports, templates and attachment downloads are disabled |
| `--allow-folder <name\|id>` | `VW_MCP_ALLOW_FOLDERS` | Only items in these folders are visible or writable (repeatable, comma separated in the variable) |
| `--allow-org <name\|id>` | `VW_MCP_ALLOW_ORGS` | Only items of these organizations are visible, and only they can be administered |
| `--disable-exec` | `VW_MCP_DISABLE_EXEC` | Disables `run_with_secrets` |
| `--audit-log <file>` | `VW_MCP_AUDIT_LOG` | Appends one JSON line per action (timestamp, action, target id, allowed, reason). It never contains secret values |

`item_list` always returns metadata only. An agent has to ask explicitly for a secret with `item_get_field` or `item_get`, or use `run_with_secrets` so the value goes straight into a process and is redacted from the captured output.

> [!IMPORTANT]
> `run_with_secrets` is a trust boundary: an agent that can run arbitrary programs with a secret can in principle transform and exfiltrate it (for example by encoding it). Use `--disable-exec` if you do not fully trust the agent, and prefer `--allow-folder` to expose only the items the agent needs.

### Tools

`vault_status`, `vault_sync`, `vault_audit`, `item_list`, `item_get`, `item_get_field`, `item_totp`, `item_create`, `item_update`, `item_delete`, `item_restore`, `item_move`, `item_share`, `folder_list`, `folder_create`, `folder_update`, `folder_delete`, `org_list`, `org_collections`, `org_collection_create`, `org_collection_delete`, `org_members`, `org_policies`, `send_list`, `send_get`, `send_create`, `send_delete`, `attachment_list`, `attachment_download`, `attachment_upload`, `attachment_delete`, `emergency_access_list`, `generate_password`, `run_with_secrets`.

Read-only tools carry the MCP `readOnlyHint` annotation and destructive tools carry `destructiveHint`, so clients can auto-approve the safe ones and ask before the rest.

## Security model

* All encryption and decryption happens locally. The server only ever receives ciphertext (the integration tests assert that plaintext secrets never appear in any request body).
* Key derivation: PBKDF2-HMAC-SHA256 or Argon2id exactly as Bitwarden specifies; vault keys are expanded with HKDF; items use AES-256-CBC with HMAC-SHA256 (encrypt-then-MAC, constant-time verification); organization keys use RSA-OAEP.
* Keys live in memory types that are zeroized on drop.
* The stored session blob is your user key encrypted with a random 512-bit session key that is never written to disk. `vwctl lock` deletes the blob.
* Sends are encrypted with a per-Send key; Send passwords are hashed client-side before they are sent.
* Attachments are encrypted with a fresh per-attachment key.
* TLS uses `rustls` with the operating system's certificate store. `--insecure` disables certificate validation and should only be used for local test servers.
* Logs go to stderr only, so they can never corrupt the MCP protocol on stdout. Set `VW_LOG=debug` for more detail.

## Environment variables

| Variable | Meaning |
| --- | --- |
| `VW_SERVER` | Server URL |
| `VW_EMAIL` | Account e-mail |
| `VW_MASTER_PASSWORD` | Master password (avoid on shared machines; prefer `VW_SESSION`) |
| `VW_SESSION` | Session key from `login` / `unlock` |
| `VW_CLIENT_ID`, `VW_CLIENT_SECRET` | Personal API key |
| `VW_INSECURE` | `1` to accept invalid TLS certificates |
| `VW_CONFIG_DIR` | Directory for stored state |
| `VW_LOG` | Log filter, e.g. `debug` |
| `VW_MCP_READ_ONLY`, `VW_MCP_MASK_SECRETS`, `VW_MCP_ALLOW_FOLDERS`, `VW_MCP_ALLOW_ORGS`, `VW_MCP_DISABLE_EXEC`, `VW_MCP_AUDIT_LOG` | MCP guardrails (see above) |
| `VW_MCP_HTTP`, `VW_MCP_HTTP_PATH`, `VW_MCP_AUTH_TOKEN`, `VW_MCP_ALLOWED_HOSTS`, `VW_MCP_STATELESS`, `VW_MCP_ALLOW_UNAUTHENTICATED` | Streamable HTTP MCP transport options |

## Development

```bash
cargo test                                  # unit, crypto, integration and end-to-end tests
cargo clippy --all-targets -- -D warnings
cargo build --release
```

The test suite covers:

* crypto against independently computed reference vectors (PBKDF2, HKDF, Send password hash) and the RFC 6238 TOTP vectors for SHA-1 / SHA-256 / SHA-512;
* an in-process mock Vaultwarden server (`tests/common`) exercising login, two-factor, API key, token refresh, every item type, organizations, Sends, attachments, import / export, audit, secret injection and every access-policy guardrail;
* end-to-end runs of the real `vwctl` binary, including the MCP protocol over stdio.

## Project layout

```
src/crypto/   KDFs, EncString, key hierarchy, Send and attachment crypto
src/api/      REST client for the Bitwarden / Vaultwarden API
src/vault/    High-level vault service (items, orgs, sends, attachments, audit, exec, import / export)
src/policy.rs Access policy and audit log for AI use
src/cli/      Command-line interface
src/mcp/      MCP server
tests/        Crypto, TOTP, integration (mock server) and end-to-end tests
```

## Acknowledgements

Inspired by [haydonryan/vaultwarden-cli](https://github.com/haydonryan/vaultwarden-cli) and [doy/rbw](https://github.com/doy/rbw). Uses the official [Rust MCP SDK](https://github.com/modelcontextprotocol/rust-sdk).

## License

MIT
