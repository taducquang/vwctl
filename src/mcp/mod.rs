//! MCP (Model Context Protocol) server exposing the vault to AI agents over stdio or Streamable HTTP.

use crate::config::Settings;
use crate::error::{Result as VwResult, VwError};
use crate::generator::{self, PassphraseOptions, PasswordOptions};
use crate::models::api::cipher_type;
use crate::policy::AccessPolicy;
use crate::vault::exec::{EnvMapping, ExecOptions};
use crate::vault::items::ItemInput;
use crate::vault::sends::SendInput;
use crate::vault::{ItemFilter, Vault};
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmcp::handler::server::{router::tool::ToolRouter, wrapper::Parameters};
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::{tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Maximum age of the in-memory vault before it is re-synchronized automatically.
const STALE_SECS: i64 = 300;

#[derive(Clone)]
pub struct VwMcpServer {
    settings: Settings,
    policy: AccessPolicy,
    offline: bool,
    vault: Arc<Mutex<Option<Vault>>>,
    tool_router: ToolRouter<Self>,
}

fn to_text(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

fn finish(res: VwResult<Value>) -> CallToolResult {
    match res {
        Ok(v) => CallToolResult::success(vec![ContentBlock::text(to_text(&v))]),
        Err(e) => {
            let hint = match &e {
                VwError::Locked(_) | VwError::Auth(_) => {
                    "\nHint: configure the MCP server with VW_SERVER plus VW_CLIENT_ID/VW_CLIENT_SECRET/VW_MASTER_PASSWORD, \
                     or run `vwctl login` and pass VW_SESSION."
                }
                _ => "",
            };
            CallToolResult::error(vec![ContentBlock::text(format!("{e}{hint}"))])
        }
    }
}

fn ser<T: serde::Serialize>(v: &T) -> VwResult<Value> {
    Ok(serde_json::to_value(v)?)
}

/// Lock the shared vault, open it lazily, keep it fresh and run `$body` with it.
macro_rules! with_vault {
    ($self:ident, $v:ident, $body:expr) => {{
        let mut guard = $self.vault.lock().await;
        let res: VwResult<Value> = async {
            if !$self.offline {
                if let Some(v) = guard.as_mut() {
                    match v.sync_if_stale(STALE_SECS).await {
                        Ok(()) => {}
                        Err(VwError::Auth(_)) => {
                            // Refresh token expired or revoked; drop cached vault and re-open.
                            *guard = None;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            if guard.is_none() {
                *guard = Some(Vault::open(&$self.settings, $self.policy.clone(), $self.offline).await?);
            }
            let $v = guard.as_mut().expect("vault initialized above");
            $body
        }
        .await;
        finish(res)
    }};
}

// ---- parameter structs ------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct ItemListParams {
    /// Free-text search over name, username and URIs.
    pub search: Option<String>,
    /// Match items whose login URI contains this text.
    pub url: Option<String>,
    /// Folder id or name (`none` for items without a folder).
    pub folder: Option<String>,
    /// Organization id or name.
    pub organization: Option<String>,
    /// Collection id or name.
    pub collection: Option<String>,
    /// `login`, `note`, `card`, `identity` or `ssh-key`.
    pub item_type: Option<String>,
    pub favorites_only: Option<bool>,
    /// List items in the trash instead.
    pub trash: Option<bool>,
    /// Maximum number of results (default 100, max 1000).
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemRefParams {
    /// Item id (preferred) or exact name.
    pub item: String,
    /// Also search items in the trash.
    pub include_trash: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemFieldParams {
    /// Item id or name.
    pub item: String,
    /// Field name: username, password, totp, uri, notes, number, code, privateKey, a custom field name, ...
    pub field: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemUpdateParams {
    /// Item id or name.
    pub item: String,
    /// Fields to change.
    #[serde(flatten)]
    pub changes: ItemInput,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemDeleteParams {
    pub item: String,
    /// Delete permanently instead of moving to the trash.
    pub permanent: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemMoveParams {
    pub item: String,
    /// Target folder id or name (`none` removes the folder).
    pub folder: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemShareParams {
    pub item: String,
    /// Organization id or name.
    pub organization: String,
    /// Collection ids or names to place the item in.
    pub collections: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FolderCreateParams {
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FolderUpdateParams {
    /// Folder id or name.
    pub folder: String,
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FolderDeleteParams {
    /// Folder id or name.
    pub folder: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrgParams {
    /// Organization id or name.
    pub organization: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrgCollectionsParams {
    /// Restrict to one organization (id or name).
    pub organization: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrgCollectionCreateParams {
    pub organization: String,
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrgCollectionDeleteParams {
    pub organization: String,
    /// Collection id or name.
    pub collection: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendRefParams {
    /// Send id or name.
    pub send: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentListParams {
    /// Item id or name.
    pub item: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDownloadParams {
    pub item: String,
    /// Attachment id or file name.
    pub attachment: String,
    /// Local path to write the decrypted file to (must not exist yet).
    pub output_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentUploadParams {
    pub item: String,
    /// Local path of the file to encrypt and upload.
    pub file_path: String,
    /// Optional file name to store (defaults to the file's name).
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDeleteParams {
    pub item: String,
    pub attachment: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct GeneratePasswordParams {
    /// `password` (default) or `passphrase`.
    pub mode: Option<String>,
    /// Password length (default 20).
    pub length: Option<usize>,
    pub uppercase: Option<bool>,
    pub lowercase: Option<bool>,
    pub digits: Option<bool>,
    pub special: Option<bool>,
    pub avoid_ambiguous: Option<bool>,
    /// Passphrase word count (default 5).
    pub words: Option<usize>,
    pub separator: Option<String>,
    pub capitalize: Option<bool>,
    pub include_number: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct RunParams {
    /// Executable to run (no shell is used; pass arguments separately).
    pub program: String,
    pub args: Vec<String>,
    /// Map vault fields to environment variables.
    pub env: Vec<EnvMapping>,
    /// Inject every field of these items as `{ITEM}_{FIELD}` variables.
    pub inject_items: Vec<String>,
    /// Working directory.
    pub cwd: Option<String>,
    /// Timeout in seconds (default 60, max 600).
    pub timeout_secs: Option<u64>,
}

// ---- tools ------------------------------------------------------------------------------------

#[tool_router(router = tool_router)]
impl VwMcpServer {
    pub fn new(settings: Settings, policy: AccessPolicy, offline: bool) -> Self {
        Self {
            settings,
            policy,
            offline,
            vault: Arc::new(Mutex::new(None)),
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        description = "Show vault status: server, account, item counts, last sync time and the active access policy.",
        annotations(read_only_hint = true)
    )]
    async fn vault_status(&self) -> CallToolResult {
        with_vault!(self, v, Ok(v.status()))
    }

    #[tool(description = "Force a synchronization with the server to pick up changes made elsewhere.")]
    async fn vault_sync(&self) -> CallToolResult {
        with_vault!(self, v, {
            v.sync().await?;
            Ok(v.status())
        })
    }

    #[tool(
        description = "Audit the vault for weak, reused and risky credentials (no passwords are returned).",
        annotations(read_only_hint = true)
    )]
    async fn vault_audit(&self) -> CallToolResult {
        with_vault!(self, v, ser(&v.audit()?))
    }

    #[tool(
        description = "List or search vault items. Returns metadata only (id, name, type, username, URIs, folder, organization) and never secrets. Use item_get or item_get_field to read a secret.",
        annotations(read_only_hint = true)
    )]
    async fn item_list(&self, Parameters(p): Parameters<ItemListParams>) -> CallToolResult {
        with_vault!(self, v, {
            let item_type = match p.item_type.as_deref() {
                Some(t) => Some(
                    cipher_type::from_name(t)
                        .ok_or_else(|| VwError::invalid(format!("unknown item type '{t}'")))?,
                ),
                None => None,
            };
            let filter = ItemFilter {
                search: p.search.clone(),
                url: p.url.clone(),
                folder: p.folder.clone(),
                organization: p.organization.clone(),
                collection: p.collection.clone(),
                item_type,
                favorites_only: p.favorites_only.unwrap_or(false),
                trash: p.trash.unwrap_or(false),
            };
            let mut list = v.list_summaries(&filter)?;
            let total = list.len();
            let limit = p.limit.unwrap_or(100).clamp(1, 1000);
            list.truncate(limit);
            Ok(json!({ "total": total, "returned": list.len(), "items": list }))
        })
    }

    #[tool(
        description = "Get one item with all its fields. Secrets are masked when the server runs with --mask-secrets.",
        annotations(read_only_hint = true)
    )]
    async fn item_get(&self, Parameters(p): Parameters<ItemRefParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.get_item(&p.item, p.include_trash.unwrap_or(false))?))
    }

    #[tool(
        description = "Read a single field of an item (username, password, totp, uri, notes, card number, custom field, ...).",
        annotations(read_only_hint = true)
    )]
    async fn item_get_field(&self, Parameters(p): Parameters<ItemFieldParams>) -> CallToolResult {
        with_vault!(self, v, Ok(json!({ "value": v.get_field(&p.item, &p.field)? })))
    }

    #[tool(
        description = "Get the current TOTP (2FA) code of a login item.",
        annotations(read_only_hint = true)
    )]
    async fn item_totp(&self, Parameters(p): Parameters<ItemRefParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.get_totp(&p.item)?))
    }

    #[tool(description = "Create a vault item (login, note, card, identity or ssh-key).")]
    async fn item_create(&self, Parameters(p): Parameters<ItemInput>) -> CallToolResult {
        with_vault!(self, v, ser(&v.create_item(&p).await?))
    }

    #[tool(description = "Update an existing item. Only the provided fields change.")]
    async fn item_update(&self, Parameters(p): Parameters<ItemUpdateParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.edit_item(&p.item, &p.changes).await?))
    }

    #[tool(
        description = "Move an item to the trash, or delete it permanently with permanent=true.",
        annotations(destructive_hint = true)
    )]
    async fn item_delete(&self, Parameters(p): Parameters<ItemDeleteParams>) -> CallToolResult {
        with_vault!(self, v, {
            let id = v.delete_item(&p.item, p.permanent.unwrap_or(false)).await?;
            Ok(json!({ "deleted": id, "permanent": p.permanent.unwrap_or(false) }))
        })
    }

    #[tool(description = "Restore an item from the trash.")]
    async fn item_restore(&self, Parameters(p): Parameters<ItemRefParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.restore_item(&p.item).await?))
    }

    #[tool(description = "Move an item into a folder (folder=none removes it from its folder).")]
    async fn item_move(&self, Parameters(p): Parameters<ItemMoveParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.move_item(&p.item, &p.folder).await?))
    }

    #[tool(description = "Share a personal item with an organization and place it in collections.")]
    async fn item_share(&self, Parameters(p): Parameters<ItemShareParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.share_item(&p.item, &p.organization, &p.collections).await?))
    }

    #[tool(description = "List folders.", annotations(read_only_hint = true))]
    async fn folder_list(&self) -> CallToolResult {
        with_vault!(self, v, ser(&v.list_folders()))
    }

    #[tool(description = "Create a folder.")]
    async fn folder_create(&self, Parameters(p): Parameters<FolderCreateParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.create_folder(&p.name).await?))
    }

    #[tool(description = "Rename a folder.")]
    async fn folder_update(&self, Parameters(p): Parameters<FolderUpdateParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.rename_folder(&p.folder, &p.name).await?))
    }

    #[tool(
        description = "Delete a folder (its items are kept and become unfiled).",
        annotations(destructive_hint = true)
    )]
    async fn folder_delete(&self, Parameters(p): Parameters<FolderDeleteParams>) -> CallToolResult {
        with_vault!(self, v, Ok(json!({ "deleted": v.delete_folder(&p.folder).await? })))
    }

    #[tool(description = "List organizations the account belongs to.", annotations(read_only_hint = true))]
    async fn org_list(&self) -> CallToolResult {
        with_vault!(self, v, ser(&v.list_orgs()))
    }

    #[tool(description = "List collections, optionally for one organization.", annotations(read_only_hint = true))]
    async fn org_collections(&self, Parameters(p): Parameters<OrgCollectionsParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.list_collections(p.organization.as_deref())?))
    }

    #[tool(description = "Create a collection in an organization.")]
    async fn org_collection_create(&self, Parameters(p): Parameters<OrgCollectionCreateParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.create_collection(&p.organization, &p.name).await?))
    }

    #[tool(description = "Delete a collection from an organization.", annotations(destructive_hint = true))]
    async fn org_collection_delete(&self, Parameters(p): Parameters<OrgCollectionDeleteParams>) -> CallToolResult {
        with_vault!(self, v, {
            Ok(json!({ "deleted": v.delete_collection(&p.organization, &p.collection).await? }))
        })
    }

    #[tool(description = "List the members of an organization.", annotations(read_only_hint = true))]
    async fn org_members(&self, Parameters(p): Parameters<OrgParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.org_members(&p.organization).await?))
    }

    #[tool(description = "List the policies of an organization.", annotations(read_only_hint = true))]
    async fn org_policies(&self, Parameters(p): Parameters<OrgParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.org_policies(&p.organization).await?))
    }

    #[tool(description = "List Sends (temporary secure shares).", annotations(read_only_hint = true))]
    async fn send_list(&self) -> CallToolResult {
        with_vault!(self, v, ser(&v.list_sends()?))
    }

    #[tool(description = "Get one Send including its share link.", annotations(read_only_hint = true))]
    async fn send_get(&self, Parameters(p): Parameters<SendRefParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.get_send(&p.send)?))
    }

    #[tool(description = "Create a text or file Send and return its share link.")]
    async fn send_create(&self, Parameters(p): Parameters<SendInput>) -> CallToolResult {
        with_vault!(self, v, ser(&v.create_send(&p).await?))
    }

    #[tool(description = "Delete a Send.", annotations(destructive_hint = true))]
    async fn send_delete(&self, Parameters(p): Parameters<SendRefParams>) -> CallToolResult {
        with_vault!(self, v, Ok(json!({ "deleted": v.delete_send(&p.send).await? })))
    }

    #[tool(description = "List the attachments of an item.", annotations(read_only_hint = true))]
    async fn attachment_list(&self, Parameters(p): Parameters<AttachmentListParams>) -> CallToolResult {
        with_vault!(self, v, ser(&v.list_attachments(&p.item)?))
    }

    #[tool(description = "Download and decrypt an attachment to a local file (the content is not returned in chat).")]
    async fn attachment_download(&self, Parameters(p): Parameters<AttachmentDownloadParams>) -> CallToolResult {
        with_vault!(self, v, {
            let path = std::path::PathBuf::from(&p.output_path);
            if path.exists() {
                return_err(VwError::invalid(format!("{} already exists", path.display())))?;
            }
            let (name, bytes) = v.download_attachment(&p.item, &p.attachment).await?;
            std::fs::write(&path, &bytes)?;
            Ok(json!({ "fileName": name, "bytes": bytes.len(), "savedTo": p.output_path }))
        })
    }

    #[tool(description = "Encrypt and upload a local file as an attachment to an item.")]
    async fn attachment_upload(&self, Parameters(p): Parameters<AttachmentUploadParams>) -> CallToolResult {
        with_vault!(self, v, {
            let name = v.add_attachment(&p.item, &p.file_path, p.name.as_deref()).await?;
            Ok(json!({ "uploaded": name }))
        })
    }

    #[tool(description = "Delete an attachment from an item.", annotations(destructive_hint = true))]
    async fn attachment_delete(&self, Parameters(p): Parameters<AttachmentDeleteParams>) -> CallToolResult {
        with_vault!(self, v, {
            v.delete_attachment(&p.item, &p.attachment).await?;
            Ok(json!({ "deleted": true }))
        })
    }

    #[tool(
        description = "List emergency access contacts (trusted) and grants (granted).",
        annotations(read_only_hint = true)
    )]
    async fn emergency_access_list(&self) -> CallToolResult {
        with_vault!(self, v, v.emergency_list().await)
    }

    #[tool(
        description = "Generate a random password or passphrase. Does not touch the vault.",
        annotations(read_only_hint = true)
    )]
    async fn generate_password(&self, Parameters(p): Parameters<GeneratePasswordParams>) -> CallToolResult {
        let res: VwResult<Value> = (|| {
            if p.mode.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("passphrase")) {
                let d = PassphraseOptions::default();
                let s = generator::generate_passphrase(&PassphraseOptions {
                    words: p.words.unwrap_or(d.words),
                    separator: p.separator.clone().unwrap_or(d.separator),
                    capitalize: p.capitalize.unwrap_or(d.capitalize),
                    include_number: p.include_number.unwrap_or(d.include_number),
                })?;
                Ok(json!({ "passphrase": s }))
            } else {
                let d = PasswordOptions::default();
                let s = generator::generate_password(&PasswordOptions {
                    length: p.length.unwrap_or(d.length),
                    uppercase: p.uppercase.unwrap_or(d.uppercase),
                    lowercase: p.lowercase.unwrap_or(d.lowercase),
                    digits: p.digits.unwrap_or(d.digits),
                    special: p.special.unwrap_or(d.special),
                    avoid_ambiguous: p.avoid_ambiguous.unwrap_or(d.avoid_ambiguous),
                    ..d
                })?;
                Ok(json!({ "password": s }))
            }
        })();
        finish(res)
    }

    #[tool(
        description = "Run a program (no shell) with vault secrets injected as environment variables, so you never need to see the secret. Captured stdout/stderr have the injected secret values redacted.",
        annotations(destructive_hint = true)
    )]
    async fn run_with_secrets(&self, Parameters(p): Parameters<RunParams>) -> CallToolResult {
        with_vault!(self, v, {
            let res = v
                .run_with_secrets(&ExecOptions {
                    program: p.program.clone(),
                    args: p.args.clone(),
                    env: p.env.clone(),
                    inject_items: p.inject_items.clone(),
                    cwd: p.cwd.clone(),
                    capture: true,
                    timeout_secs: p.timeout_secs,
                    scrub: true,
                })
                .await?;
            ser(&res)
        })
    }
}

fn return_err(e: VwError) -> VwResult<()> {
    Err(e)
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for VwMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("vwctl", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Vaultwarden/Bitwarden vault access. Use item_list to discover items (metadata only), then item_get_field or item_totp for a specific secret. Prefer run_with_secrets when a command needs credentials so secrets never enter the conversation. Write tools may be disabled by the server policy (read-only, scoped folders/organizations, masked secrets). Never repeat secrets back to the user unless explicitly asked.",
            )
    }
}

/// Serve the MCP protocol on stdin/stdout until the client disconnects.
pub async fn serve(settings: Settings, policy: AccessPolicy, offline: bool) -> VwResult<()> {
    let server = VwMcpServer::new(settings, policy, offline);
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| VwError::Config(format!("failed to start MCP server: {e}")))?;
    running
        .waiting()
        .await
        .map_err(|e| VwError::Config(format!("MCP server stopped unexpectedly: {e}")))?;
    Ok(())
}

/// Configuration for Streamable HTTP MCP transport.
pub struct HttpConfig {
    /// Socket address to bind to (e.g. `127.0.0.1:8080` or `0.0.0.0:8080`).
    pub bind: String,
    /// HTTP mount path for the MCP endpoint (default `/mcp`).
    pub path: String,
    /// Optional Bearer / `X-API-Key` authentication token.
    pub auth_token: Option<Zeroizing<String>>,
    /// Allow binding to a non-loopback address without `auth_token`.
    pub allow_unauthenticated: bool,
    /// Allowed `Host` header values (`*` disables host validation).
    pub allowed_hosts: Vec<String>,
    /// Serve Streamable HTTP statelessly (no `Mcp-Session-Id`, JSON responses preferred).
    pub stateless: bool,
}

#[derive(Clone)]
struct AuthState {
    token_sha256: Option<Arc<Zeroizing<[u8; 32]>>>,
}

fn sha256_bytes(s: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    hasher.finalize().into()
}

fn extract_auth_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    if let Some(raw) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some((scheme, token)) = raw.split_once(' ') {
            if scheme.eq_ignore_ascii_case("bearer") {
                let t = token.trim();
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
    }
    if let Some(raw) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let t = raw.trim();
        if !t.is_empty() {
            return Some(t);
        }
    }
    None
}

async fn require_auth(State(auth): State<AuthState>, req: Request, next: Next) -> Response {
    let Some(expected) = auth.token_sha256.as_ref() else {
        return next.run(req).await;
    };
    let authorized = extract_auth_token(req.headers())
        .map(|provided| {
            let digest = Zeroizing::new(sha256_bytes(provided));
            bool::from(digest.as_ref().ct_eq(expected.as_ref().as_slice()))
        })
        .unwrap_or(false);
    if authorized {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"vwctl-mcp\"")],
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response()
    }
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "name": "vwctl",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

fn normalize_http_path(path: &str) -> VwResult<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(VwError::Config("HTTP MCP path cannot be empty".into()));
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let cleaned = if with_slash.len() > 1 {
        with_slash.trim_end_matches('/').to_string()
    } else {
        with_slash
    };
    Ok(cleaned)
}

fn is_loopback_bind(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    let host = bind
        .strip_prefix('[')
        .and_then(|s| s.split_once(']').map(|(h, _)| h))
        .unwrap_or_else(|| bind.rsplit_once(':').map(|(h, _)| h).unwrap_or(bind));
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// Build the Streamable HTTP axum [`Router`] and shutdown [`CancellationToken`].
pub fn build_http_router(
    settings: Settings,
    policy: AccessPolicy,
    offline: bool,
    http: &HttpConfig,
) -> VwResult<(Router, CancellationToken)> {
    let token_sha256 = match http.auth_token.as_ref() {
        Some(t) => {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return Err(VwError::Config("VW_MCP_AUTH_TOKEN / --auth-token cannot be empty".into()));
            }
            Some(Arc::new(Zeroizing::new(sha256_bytes(trimmed))))
        }
        None => None,
    };

    if token_sha256.is_none() && !http.allow_unauthenticated && !is_loopback_bind(&http.bind) {
        return Err(VwError::Config(format!(
            "refusing to bind HTTP MCP server to non-loopback address '{}' without --auth-token (VW_MCP_AUTH_TOKEN); pass --allow-unauthenticated to override",
            http.bind
        )));
    }

    if !is_loopback_bind(&http.bind) && !policy.disable_exec {
        tracing::warn!(
            "HTTP MCP server is bound to non-loopback address '{}' with run_with_secrets enabled; consider setting --disable-exec (VW_MCP_DISABLE_EXEC=true)",
            http.bind
        );
    }

    let path = normalize_http_path(&http.path)?;
    let ct = CancellationToken::new();

    let mut cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(!http.stateless)
        .with_json_response(true)
        .with_cancellation_token(ct.child_token());

    if http.allowed_hosts.iter().any(|h| h.trim() == "*") {
        cfg = cfg.disable_allowed_hosts();
    } else if !http.allowed_hosts.is_empty() {
        let hosts: Vec<String> = http
            .allowed_hosts
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !hosts.is_empty() {
            cfg = cfg.with_allowed_hosts(hosts);
        }
    }

    let server = VwMcpServer::new(settings, policy, offline);
    let mcp_service: StreamableHttpService<VwMcpServer, LocalSessionManager> =
        StreamableHttpService::new(move || Ok(server.clone()), Default::default(), cfg);

    let auth_state = AuthState { token_sha256 };
    let mcp_router = if path == "/" {
        Router::new().fallback_service(mcp_service)
    } else {
        Router::new().nest_service(&path, mcp_service)
    }
    .layer(middleware::from_fn_with_state(auth_state, require_auth));

    let router = if path == "/health" {
        mcp_router
    } else {
        Router::new().route("/health", get(health)).merge(mcp_router)
    };

    Ok((router, ct))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Serve the MCP protocol over Streamable HTTP until interrupted.
pub async fn serve_http(
    settings: Settings,
    policy: AccessPolicy,
    offline: bool,
    http: HttpConfig,
) -> VwResult<()> {
    let path = normalize_http_path(&http.path)?;
    let (router, ct) = build_http_router(settings, policy, offline, &http)?;
    let listener = tokio::net::TcpListener::bind(&http.bind)
        .await
        .map_err(|e| VwError::Config(format!("failed to bind HTTP MCP server on '{}': {e}", http.bind)))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| VwError::Config(format!("failed to inspect local bind address: {e}")))?;

    tracing::info!("vwctl MCP Streamable HTTP listening on http://{local_addr}{path}");
    eprintln!("vwctl MCP Streamable HTTP listening on http://{local_addr}{path}");

    let shutdown_ct = ct.clone();
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            shutdown_ct.cancel();
        })
        .await
        .map_err(|e| VwError::Config(format!("HTTP MCP server exited with error: {e}")))?;

    Ok(())
}
