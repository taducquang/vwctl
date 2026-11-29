//! MCP (Model Context Protocol) server exposing the vault to AI agents over stdio.

use crate::config::Settings;
use crate::error::{Result as VwResult, VwError};
use crate::generator::{self, PassphraseOptions, PasswordOptions};
use crate::policy::AccessPolicy;
use crate::vault::exec::{EnvMapping, ExecOptions};
use crate::vault::items::ItemInput;
use crate::vault::sends::SendInput;
use crate::vault::{ItemFilter, Vault};
use crate::models::api::cipher_type;
use rmcp::handler::server::{router::tool::ToolRouter, wrapper::Parameters};
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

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
            if guard.is_none() {
                *guard = Some(Vault::open(&$self.settings, $self.policy.clone(), $self.offline).await?);
            } else if !$self.offline {
                if let Some(v) = guard.as_mut() {
                    v.sync_if_stale(STALE_SECS).await?;
                }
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
