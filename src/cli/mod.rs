//! Command-line interface.

pub mod output;

use crate::api::TwoFactor;
use crate::config::Settings;
use crate::error::{Result, VwError};
use crate::generator::{self, PassphraseOptions, PasswordOptions};
use crate::models::api::{cipher_type, CipherIdentity};
use crate::policy::AccessPolicy;
use crate::vault::exec::{EnvMapping, ExecOptions};
use crate::vault::items::{FieldInput, ItemInput};
use crate::vault::orgs::MemberCollection;
use crate::vault::sends::{receive_send, SendInput};
use crate::vault::{ItemFilter, Vault};
use clap::{Args, Parser, Subcommand, ValueEnum};
use output::{emit, info};
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Table,
    Json,
    Raw,
}

/// vwctl – Vaultwarden / Bitwarden command-line client and MCP server for humans and AI agents.
#[derive(Parser, Debug)]
#[command(name = "vwctl", version, about, long_about = None)]
pub struct Cli {
    /// Server URL, e.g. https://vault.example.com
    #[arg(long, global = true, env = "VW_SERVER")]
    pub server: Option<String>,
    /// Account e-mail address
    #[arg(long, global = true, env = "VW_EMAIL")]
    pub email: Option<String>,
    /// Session key printed by `login` / `unlock`
    #[arg(long, global = true, env = "VW_SESSION", hide_env_values = true)]
    pub session: Option<String>,
    /// Accept invalid TLS certificates (self-signed servers)
    #[arg(long, global = true, env = "VW_INSECURE")]
    pub insecure: bool,
    /// Directory for stored state
    #[arg(long, global = true, env = "VW_CONFIG_DIR")]
    pub config_dir: Option<PathBuf>,
    /// Output format
    #[arg(long, global = true, value_enum, default_value_t = Format::Table)]
    pub format: Format,
    /// Use the locally cached vault instead of contacting the server
    #[arg(long, global = true)]
    pub offline: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Log in and store an encrypted local session
    Login(LoginArgs),
    /// Unlock the stored vault and print a new session key
    Unlock(UnlockArgs),
    /// Forget the session key (the master password is needed again)
    Lock,
    /// Delete all locally stored data
    Logout,
    /// Show account / vault status
    Status,
    /// Synchronize with the server
    Sync,
    /// Report weak, reused and risky credentials (never prints passwords)
    Audit,
    /// Export the vault as unencrypted Bitwarden JSON
    Export(ExportArgs),
    /// Import a Bitwarden unencrypted JSON export
    Import(ImportArgs),
    /// Delete ALL items in the vault
    Purge(PurgeArgs),
    /// Manage vault items
    #[command(subcommand)]
    Item(Box<ItemCmd>),
    /// Manage folders
    #[command(subcommand)]
    Folder(FolderCmd),
    /// Manage organizations, collections and members
    #[command(subcommand)]
    Org(OrgCmd),
    /// Manage Sends
    #[command(subcommand)]
    Send(SendCmd),
    /// Manage item attachments
    #[command(subcommand)]
    Attachment(AttachmentCmd),
    /// Manage emergency access
    #[command(subcommand)]
    Emergency(EmergencyCmd),
    /// Run a program with vault secrets injected as environment variables
    Run(RunArgs),
    /// Render a template containing {{ vw("item", "field") }} placeholders
    Template(TemplateArgs),
    /// Print environment variable assignments for items
    Env(EnvArgs),
    /// Generate passwords and passphrases
    #[command(subcommand)]
    Generate(GenerateCmd),
    /// Start the MCP server (stdio by default, or Streamable HTTP with --http)
    Mcp(McpArgs),
}

#[derive(Args, Debug)]
pub struct LoginArgs {
    /// Log in with a personal API key (--client-id / --client-secret or VW_CLIENT_ID / VW_CLIENT_SECRET)
    #[arg(long)]
    pub api_key: bool,
    #[arg(long, env = "VW_CLIENT_ID")]
    pub client_id: Option<String>,
    #[arg(long, env = "VW_CLIENT_SECRET", hide_env_values = true)]
    pub client_secret: Option<String>,
    /// Read the master password from the first line of stdin
    #[arg(long)]
    pub password_stdin: bool,
    /// Two-factor provider id (0 authenticator, 1 e-mail, 3 YubiKey)
    #[arg(long)]
    pub two_factor_provider: Option<u8>,
    /// Two-factor code
    #[arg(long)]
    pub two_factor_token: Option<String>,
    /// Print only the session key on stdout
    #[arg(long)]
    pub raw: bool,
}

#[derive(Args, Debug)]
pub struct UnlockArgs {
    #[arg(long)]
    pub password_stdin: bool,
    /// Print only the session key on stdout
    #[arg(long)]
    pub raw: bool,
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    /// Write to this file instead of stdout
    #[arg(long, short)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub include_trash: bool,
}

#[derive(Args, Debug)]
pub struct ImportArgs {
    pub file: PathBuf,
}

#[derive(Args, Debug)]
pub struct PurgeArgs {
    /// Confirm that every item will be permanently deleted
    #[arg(long)]
    pub yes: bool,
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Args, Debug, Default)]
pub struct ItemFields {
    /// Notes
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long)]
    pub favorite: Option<bool>,
    /// Folder id or name (`none` removes the folder)
    #[arg(long)]
    pub folder: Option<String>,
    /// Organization id or name
    #[arg(long)]
    pub org: Option<String>,
    /// Collection id or name (repeatable)
    #[arg(long = "collection")]
    pub collections: Vec<String>,
    /// Login username
    #[arg(long)]
    pub username: Option<String>,
    /// Login password (visible in shell history; prefer --prompt-password or --generate-password)
    #[arg(long)]
    pub password: Option<String>,
    /// Prompt for the password without echo
    #[arg(long)]
    pub prompt_password: bool,
    /// Generate a random password
    #[arg(long)]
    pub generate_password: bool,
    /// Length of the generated password
    #[arg(long, default_value_t = 20)]
    pub length: usize,
    /// TOTP secret or otpauth:// URI
    #[arg(long)]
    pub totp: Option<String>,
    /// Login URI (repeatable; replaces existing URIs when given)
    #[arg(long = "uri")]
    pub uris: Vec<String>,
    #[arg(long)]
    pub cardholder: Option<String>,
    #[arg(long)]
    pub brand: Option<String>,
    #[arg(long)]
    pub number: Option<String>,
    #[arg(long)]
    pub exp_month: Option<String>,
    #[arg(long)]
    pub exp_year: Option<String>,
    #[arg(long)]
    pub code: Option<String>,
    /// Identity field as key=value, e.g. firstName=Ada (repeatable)
    #[arg(long = "identity-field")]
    pub identity_fields: Vec<String>,
    /// File containing the SSH private key
    #[arg(long)]
    pub private_key_file: Option<PathBuf>,
    /// SSH public key
    #[arg(long)]
    pub public_key: Option<String>,
    /// SSH key fingerprint
    #[arg(long)]
    pub fingerprint: Option<String>,
    /// Custom text field as name=value (repeatable)
    #[arg(long = "field")]
    pub fields: Vec<String>,
    /// Custom hidden field as name=value (repeatable)
    #[arg(long = "hidden-field")]
    pub hidden_fields: Vec<String>,
}

const IDENTITY_KEYS: &[&str] = &[
    "title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city", "state",
    "postalCode", "country", "company", "email", "phone", "ssn", "username", "passportNumber", "licenseNumber",
];

fn parse_kv(s: &str) -> Result<(String, String)> {
    s.split_once('=')
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| VwError::invalid(format!("expected name=value, got '{s}'")))
}

impl ItemFields {
    fn to_input(&self, item_type: Option<String>, name: Option<String>, remove_fields: Vec<String>) -> Result<ItemInput> {
        let password = if self.prompt_password {
            Some(prompt_secret("Item password: ")?.to_string())
        } else if self.generate_password {
            Some(generator::generate_password(&PasswordOptions {
                length: self.length,
                ..Default::default()
            })?)
        } else {
            self.password.clone()
        };
        let identity = if self.identity_fields.is_empty() {
            None
        } else {
            let mut m = serde_json::Map::new();
            for kv in &self.identity_fields {
                let (k, v) = parse_kv(kv)?;
                if !IDENTITY_KEYS.contains(&k.as_str()) {
                    return Err(VwError::invalid(format!(
                        "unknown identity field '{k}' (valid: {})",
                        IDENTITY_KEYS.join(", ")
                    )));
                }
                m.insert(k, serde_json::Value::String(v));
            }
            Some(serde_json::from_value::<CipherIdentity>(serde_json::Value::Object(m))?)
        };
        let mut fields = Vec::new();
        for f in &self.fields {
            let (n, v) = parse_kv(f)?;
            fields.push(FieldInput {
                name: n,
                value: v,
                hidden: false,
            });
        }
        for f in &self.hidden_fields {
            let (n, v) = parse_kv(f)?;
            fields.push(FieldInput {
                name: n,
                value: v,
                hidden: true,
            });
        }
        let private_key = match &self.private_key_file {
            Some(p) => Some(std::fs::read_to_string(p)?),
            None => None,
        };
        Ok(ItemInput {
            item_type,
            name,
            notes: self.notes.clone(),
            favorite: self.favorite,
            reprompt: None,
            folder: self.folder.clone(),
            organization: self.org.clone(),
            collections: if self.collections.is_empty() { None } else { Some(self.collections.clone()) },
            username: self.username.clone(),
            password,
            totp: self.totp.clone(),
            uris: if self.uris.is_empty() { None } else { Some(self.uris.clone()) },
            cardholder_name: self.cardholder.clone(),
            brand: self.brand.clone(),
            number: self.number.clone(),
            exp_month: self.exp_month.clone(),
            exp_year: self.exp_year.clone(),
            code: self.code.clone(),
            identity,
            private_key,
            public_key: self.public_key.clone(),
            key_fingerprint: self.fingerprint.clone(),
            fields: if fields.is_empty() { None } else { Some(fields) },
            remove_fields: if remove_fields.is_empty() { None } else { Some(remove_fields) },
        })
    }
}

#[derive(Subcommand, Debug)]
pub enum ItemCmd {
    /// List items (metadata only unless --full)
    List(ItemListArgs),
    /// Search items by name, username or URL
    Search {
        query: String,
        #[arg(long)]
        full: bool,
    },
    /// Show one item including secrets
    Get {
        /// Item id or name
        item: String,
        /// Include items in the trash
        #[arg(long)]
        trash: bool,
    },
    /// Print a single field value (username, password, totp, uri, notes, card number, custom field, ...)
    Field { item: String, field: String },
    /// Print the current TOTP code
    Totp { item: String },
    /// Create an item
    Create {
        /// Item name
        name: String,
        /// login, note, card, identity or ssh-key
        #[arg(long = "type", default_value = "login")]
        item_type: String,
        #[command(flatten)]
        fields: ItemFields,
    },
    /// Edit an item (only the given fields change)
    Edit {
        item: String,
        #[arg(long)]
        name: Option<String>,
        /// Remove a custom field by name (repeatable)
        #[arg(long = "remove-field")]
        remove_fields: Vec<String>,
        #[command(flatten)]
        fields: ItemFields,
    },
    /// Move an item to the trash (or delete permanently)
    Delete {
        item: String,
        #[arg(long)]
        permanent: bool,
    },
    /// Restore an item from the trash
    Restore { item: String },
    /// Move an item to a folder (`none` clears it)
    Move { item: String, folder: String },
    /// Share a personal item with an organization
    Share {
        item: String,
        #[arg(long)]
        org: String,
        #[arg(long = "collection", required = true)]
        collections: Vec<String>,
    },
    /// List items in the trash
    Trash,
}

#[derive(Args, Debug)]
pub struct ItemListArgs {
    #[arg(long)]
    pub search: Option<String>,
    #[arg(long)]
    pub url: Option<String>,
    #[arg(long)]
    pub folder: Option<String>,
    #[arg(long)]
    pub org: Option<String>,
    #[arg(long)]
    pub collection: Option<String>,
    /// login, note, card, identity or ssh-key
    #[arg(long = "type")]
    pub item_type: Option<String>,
    #[arg(long)]
    pub favorites: bool,
    #[arg(long)]
    pub trash: bool,
    /// Print full items (includes secrets) instead of summaries
    #[arg(long)]
    pub full: bool,
}

#[derive(Subcommand, Debug)]
pub enum FolderCmd {
    List,
    Create { name: String },
    Rename { folder: String, new_name: String },
    Delete { folder: String },
}

#[derive(Subcommand, Debug)]
pub enum OrgCmd {
    /// List organizations
    List,
    /// List collections
    Collections {
        #[arg(long)]
        org: Option<String>,
    },
    CollectionCreate { org: String, name: String },
    CollectionRename { org: String, collection: String, new_name: String },
    CollectionDelete { org: String, collection: String },
    /// List members
    Members { org: String },
    /// Invite members by e-mail
    Invite {
        org: String,
        #[arg(required = true)]
        emails: Vec<String>,
        /// owner, admin, manager or user
        #[arg(long, default_value = "user")]
        role: String,
        /// Grant access to all collections
        #[arg(long)]
        access_all: bool,
        /// Collection as name[:ro][:hide] (repeatable)
        #[arg(long = "collection")]
        collections: Vec<String>,
    },
    /// Confirm an accepted member
    Confirm { org: String, member: String },
    /// Re-send an invitation
    Reinvite { org: String, member: String },
    /// Remove a member
    RemoveMember { org: String, member: String },
    /// Show organization policies
    Policies { org: String },
}

#[derive(Args, Debug, Default)]
pub struct SendFields {
    #[arg(long)]
    pub name: Option<String>,
    /// Text content (text sends)
    #[arg(long)]
    pub text: Option<String>,
    /// File to send (file sends)
    #[arg(long)]
    pub file: Option<PathBuf>,
    #[arg(long)]
    pub notes: Option<String>,
    /// Password protecting the Send
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub max_access_count: Option<u32>,
    /// Days until deletion (1-31, default 7)
    #[arg(long)]
    pub delete_in_days: Option<u32>,
    #[arg(long)]
    pub expire_in_days: Option<u32>,
    #[arg(long)]
    pub disabled: Option<bool>,
    #[arg(long)]
    pub hide_email: Option<bool>,
    /// Hide text by default
    #[arg(long)]
    pub hidden: Option<bool>,
}

impl SendFields {
    fn to_input(&self, send_type: Option<String>) -> SendInput {
        SendInput {
            send_type,
            name: self.name.clone(),
            text: self.text.clone(),
            file_path: self.file.as_ref().map(|p| p.to_string_lossy().to_string()),
            notes: self.notes.clone(),
            password: self.password.clone(),
            max_access_count: self.max_access_count,
            delete_in_days: self.delete_in_days,
            expire_in_days: self.expire_in_days,
            disabled: self.disabled,
            hide_email: self.hide_email,
            hidden: self.hidden,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum SendCmd {
    List,
    Get { send: String },
    /// Create a text or file Send
    Create {
        /// text or file
        #[arg(long = "type", default_value = "text")]
        send_type: String,
        #[command(flatten)]
        fields: SendFields,
    },
    Edit {
        send: String,
        #[command(flatten)]
        fields: SendFields,
    },
    Delete { send: String },
    RemovePassword { send: String },
    /// Open a Send from its public link
    Receive {
        url: String,
        #[arg(long)]
        password: Option<String>,
        /// Where to write a received file (defaults to the file's name)
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum AttachmentCmd {
    List { item: String },
    /// Encrypt and upload a file
    #[command(alias = "upload")]
    Add {
        item: String,
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    Download {
        item: String,
        attachment: String,
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    Delete { item: String, attachment: String },
}

#[derive(Subcommand, Debug)]
pub enum EmergencyCmd {
    List,
    Invite {
        email: String,
        /// view or takeover
        #[arg(long = "type", default_value = "view")]
        access_type: String,
        #[arg(long, default_value_t = 7)]
        wait_days: u32,
    },
    Delete { id: String },
    Initiate { id: String },
    Approve { id: String },
    Reject { id: String },
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Map a field to a variable: NAME=item[/field] (default field: password). Repeatable.
    #[arg(long = "env", short = 'e')]
    pub env: Vec<String>,
    /// Inject every field of an item as {ITEM}_{FIELD}. Repeatable.
    #[arg(long = "item", short = 'i')]
    pub items: Vec<String>,
    #[arg(long)]
    pub cwd: Option<String>,
    /// Program and arguments (after `--`)
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct TemplateArgs {
    /// Template file (`-` for stdin)
    pub file: String,
    #[arg(long, short)]
    pub output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct EnvArgs {
    #[arg(required = true)]
    pub items: Vec<String>,
    /// bash, powershell, dotenv or json
    #[arg(long, default_value = "bash")]
    pub shell: String,
}

#[derive(Subcommand, Debug)]
pub enum GenerateCmd {
    Password {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_uppercase: bool,
        #[arg(long)]
        no_lowercase: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_special: bool,
        #[arg(long)]
        avoid_ambiguous: bool,
        #[arg(long, default_value_t = 1)]
        min_digits: usize,
        #[arg(long, default_value_t = 1)]
        min_special: usize,
    },
    Passphrase {
        #[arg(long, default_value_t = 5)]
        words: usize,
        #[arg(long, default_value = "-")]
        separator: String,
        #[arg(long)]
        capitalize: bool,
        #[arg(long)]
        include_number: bool,
    },
}

#[derive(Args)]
pub struct McpArgs {
    /// Reject every tool that modifies the vault
    #[arg(long, env = "VW_MCP_READ_ONLY")]
    pub read_only: bool,
    /// Mask passwords, TOTP seeds, card numbers and other secrets in tool results
    #[arg(long, env = "VW_MCP_MASK_SECRETS")]
    pub mask_secrets: bool,
    /// Only expose items in this folder (name or id; repeatable)
    #[arg(long = "allow-folder", env = "VW_MCP_ALLOW_FOLDERS", value_delimiter = ',')]
    pub allow_folders: Vec<String>,
    /// Only expose items of this organization (name or id; repeatable)
    #[arg(long = "allow-org", env = "VW_MCP_ALLOW_ORGS", value_delimiter = ',')]
    pub allow_orgs: Vec<String>,
    /// Disable the run_with_secrets tool
    #[arg(long, env = "VW_MCP_DISABLE_EXEC")]
    pub disable_exec: bool,
    /// Append a JSONL audit trail to this file
    #[arg(long, env = "VW_MCP_AUDIT_LOG")]
    pub audit_log: Option<PathBuf>,
    /// Serve MCP over Streamable HTTP on this address (e.g. 0.0.0.0:8080) instead of stdio
    #[arg(long, env = "VW_MCP_HTTP")]
    pub http: Option<String>,
    /// HTTP endpoint path when --http is enabled
    #[arg(long, env = "VW_MCP_HTTP_PATH", default_value = "/mcp")]
    pub http_path: String,
    /// Require this Bearer token (Authorization: Bearer or X-API-Key) for HTTP MCP requests
    #[arg(long, env = "VW_MCP_AUTH_TOKEN", hide_env_values = true)]
    pub auth_token: Option<String>,
    /// Allow binding HTTP MCP to a non-loopback address without --auth-token
    #[arg(long, env = "VW_MCP_ALLOW_UNAUTHENTICATED")]
    pub allow_unauthenticated: bool,
    /// Allowed Host header values in HTTP mode (comma-separated, or `*` to allow any host)
    #[arg(long = "allowed-host", env = "VW_MCP_ALLOWED_HOSTS", value_delimiter = ',')]
    pub allowed_hosts: Vec<String>,
    /// Use stateless Streamable HTTP (no Mcp-Session-Id required; prefers JSON responses)
    #[arg(long, env = "VW_MCP_STATELESS")]
    pub stateless: bool,
}

impl std::fmt::Debug for McpArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpArgs")
            .field("read_only", &self.read_only)
            .field("mask_secrets", &self.mask_secrets)
            .field("allow_folders", &self.allow_folders)
            .field("allow_orgs", &self.allow_orgs)
            .field("disable_exec", &self.disable_exec)
            .field("audit_log", &self.audit_log)
            .field("http", &self.http)
            .field("http_path", &self.http_path)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "********"))
            .field("allow_unauthenticated", &self.allow_unauthenticated)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("stateless", &self.stateless)
            .finish()
    }
}

impl McpArgs {
    pub fn policy(&self) -> AccessPolicy {
        AccessPolicy {
            read_only: self.read_only,
            mask_secrets: self.mask_secrets,
            allow_folders: self.allow_folders.clone(),
            allow_orgs: self.allow_orgs.clone(),
            disable_exec: self.disable_exec,
            audit_log: self.audit_log.clone(),
        }
    }

    pub fn http_config(&self) -> Option<crate::mcp::HttpConfig> {
        self.http.as_ref().map(|bind| crate::mcp::HttpConfig {
            bind: bind.clone(),
            path: self.http_path.clone(),
            auth_token: self.auth_token.clone().map(Zeroizing::new),
            allow_unauthenticated: self.allow_unauthenticated,
            allowed_hosts: self.allowed_hosts.clone(),
            stateless: self.stateless,
        })
    }
}

// -------------------------------------------------------------------------------------------------
// helpers
// -------------------------------------------------------------------------------------------------

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    Ok(Zeroizing::new(rpassword::read_password()?))
}

fn read_stdin_line() -> Result<String> {
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    read_stdin_line()
}

fn master_password(settings: &Settings, from_stdin: bool) -> Result<Zeroizing<String>> {
    if let Some(p) = &settings.master_password {
        return Ok(p.clone());
    }
    if from_stdin {
        return Ok(Zeroizing::new(read_stdin_line()?));
    }
    prompt_secret("Master password: ")
}

pub fn settings_from(cli: &Cli) -> Settings {
    let mut s = Settings::from_env();
    if let Some(v) = &cli.server {
        s.server = Some(v.clone());
    }
    if let Some(v) = &cli.email {
        s.email = Some(v.clone());
    }
    if let Some(v) = &cli.session {
        s.session = Some(Zeroizing::new(v.clone()));
    }
    if cli.insecure {
        s.insecure = true;
    }
    if let Some(v) = &cli.config_dir {
        s.config_dir = Some(v.clone());
    }
    s
}

async fn open(settings: &Settings, cli: &Cli) -> Result<Vault> {
    Vault::open(settings, AccessPolicy::default(), cli.offline).await
}

fn print_session(key: &str, raw: bool) {
    if raw {
        println!("{key}");
    } else {
        eprintln!("Use this session key for later commands:");
        println!("  PowerShell: $env:VW_SESSION=\"{key}\"");
        println!("  bash/zsh:   export VW_SESSION=\"{key}\"");
    }
}

fn item_columns() -> [(&'static str, &'static str); 6] {
    [
        ("ID", "id"),
        ("NAME", "name"),
        ("TYPE", "typeName"),
        ("USERNAME", "username"),
        ("FOLDER", "folderName"),
        ("ORG", "organizationName"),
    ]
}

async fn login(settings: &Settings, cli: &Cli, args: &LoginArgs) -> Result<()> {
    let password = master_password(settings, args.password_stdin)?;
    let outcome = if args.api_key {
        let cid = args
            .client_id
            .clone()
            .ok_or_else(|| VwError::invalid("--client-id (or VW_CLIENT_ID) is required with --api-key"))?;
        let secret = args
            .client_secret
            .clone()
            .ok_or_else(|| VwError::invalid("--client-secret (or VW_CLIENT_SECRET) is required with --api-key"))?;
        Vault::login_with_api_key(settings, &cid, &secret, settings.email.as_deref(), &password, true).await?
    } else {
        let email = match &settings.email {
            Some(e) => e.clone(),
            None => prompt_line("Email: ")?,
        };
        let mut two = args.two_factor_token.clone().map(|t| TwoFactor {
            provider: args.two_factor_provider.unwrap_or(0),
            token: t,
            remember: false,
        });
        loop {
            match Vault::login_with_password(settings, &email, &password, two.clone(), true).await {
                Err(VwError::TwoFactorRequired(providers)) if two.is_none() => {
                    let provider = args
                        .two_factor_provider
                        .or_else(|| [0u8, 3, 1].into_iter().find(|p| providers.contains(p)))
                        .ok_or_else(|| {
                            VwError::Auth(format!(
                                "this account requires a two-factor method that vwctl cannot prompt for (offered: {providers:?})"
                            ))
                        })?;
                    if provider == 1 {
                        Vault::request_email_two_factor(settings, &email, &password).await?;
                        info("A login code was sent to your e-mail address.");
                    }
                    let token = prompt_line("Two-step login code: ")?;
                    two = Some(TwoFactor {
                        provider,
                        token: token.trim().to_string(),
                        remember: false,
                    });
                }
                other => break other?,
            }
        }
    };
    info(&format!("Logged in as {}.", outcome.vault.email()));
    print_session(&outcome.session_key, args.raw);
    let _ = cli;
    Ok(())
}

fn write_output(path: &Option<PathBuf>, bytes: &[u8]) -> Result<()> {
    match path {
        Some(p) => {
            std::fs::write(p, bytes)?;
            Ok(())
        }
        None => {
            std::io::stdout().write_all(bytes)?;
            Ok(())
        }
    }
}

fn shell_quote(shell: &str, name: &str, value: &str) -> String {
    match shell {
        "powershell" | "pwsh" => format!("$env:{name}='{}'", value.replace('\'', "''")),
        "dotenv" => format!("{name}=\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")),
        _ => format!("export {name}='{}'", value.replace('\'', "'\\''")),
    }
}

fn parse_item_type(t: &str) -> Result<u8> {
    cipher_type::from_name(t)
        .ok_or_else(|| VwError::invalid(format!("unknown item type '{t}' (use login, note, card, identity or ssh-key)")))
}

/// Execute the CLI and return the process exit code.
pub async fn run(cli: Cli) -> Result<i32> {
    let settings = settings_from(&cli);
    let fmt = cli.format;
    match &cli.command {
        Command::Login(args) => login(&settings, &cli, args).await?,
        Command::Unlock(args) => {
            let pw = master_password(&settings, args.password_stdin)?;
            let key = Vault::unlock_with_password(&settings, &pw).await?;
            info("Vault unlocked.");
            print_session(&key, args.raw);
        }
        Command::Lock => {
            Vault::lock(&settings)?;
            info("Vault locked.");
        }
        Command::Logout => {
            Vault::logout(&settings)?;
            info("Logged out; local data removed.");
        }
        Command::Status => {
            let v = open(&settings, &cli).await?;
            emit(fmt, &v.status(), &[])?;
        }
        Command::Sync => {
            let mut v = open(&settings, &cli).await?;
            v.sync().await?;
            info("Vault synchronized.");
        }
        Command::Audit => {
            let v = open(&settings, &cli).await?;
            let report = v.audit()?;
            emit(if fmt == Format::Table { Format::Json } else { fmt }, &report, &[])?;
        }
        Command::Export(args) => {
            let v = open(&settings, &cli).await?;
            let data = v.export_json(args.include_trash)?;
            let text = serde_json::to_string_pretty(&data)?;
            if args.output.is_some() {
                info("Warning: the export contains all secrets in plain text.");
            }
            write_output(&args.output, format!("{text}\n").as_bytes())?;
        }
        Command::Import(args) => {
            let mut v = open(&settings, &cli).await?;
            let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&args.file)?)?;
            let n = v.import_json(&data).await?;
            info(&format!("Imported {n} items."));
        }
        Command::Purge(args) => {
            if !args.yes {
                return Err(VwError::invalid("this permanently deletes ALL items; pass --yes to confirm"));
            }
            let mut v = open(&settings, &cli).await?;
            let pw = master_password(&settings, args.password_stdin)?;
            v.purge(&pw).await?;
            info("All items deleted.");
        }
        Command::Item(cmd) => item_cmd(&settings, &cli, cmd.as_ref()).await?,
        Command::Folder(cmd) => {
            let mut v = open(&settings, &cli).await?;
            match cmd {
                FolderCmd::List => emit(fmt, &v.list_folders(), &[("ID", "id"), ("NAME", "name")])?,
                FolderCmd::Create { name } => emit(fmt, &v.create_folder(name).await?, &[])?,
                FolderCmd::Rename { folder, new_name } => emit(fmt, &v.rename_folder(folder, new_name).await?, &[])?,
                FolderCmd::Delete { folder } => {
                    let id = v.delete_folder(folder).await?;
                    info(&format!("Deleted folder {id}."));
                }
            }
        }
        Command::Org(cmd) => org_cmd(&settings, &cli, cmd).await?,
        Command::Send(cmd) => send_cmd(&settings, &cli, cmd).await?,
        Command::Attachment(cmd) => {
            let mut v = open(&settings, &cli).await?;
            match cmd {
                AttachmentCmd::List { item } => emit(
                    fmt,
                    &v.list_attachments(item)?,
                    &[("ID", "id"), ("FILE", "fileName"), ("SIZE", "sizeName")],
                )?,
                AttachmentCmd::Add { item, file, name } => {
                    let n = v.add_attachment(item, &file.to_string_lossy(), name.as_deref()).await?;
                    info(&format!("Uploaded attachment '{n}'."));
                }
                AttachmentCmd::Download { item, attachment, output } => {
                    let (name, bytes) = v.download_attachment(item, attachment).await?;
                    let safe = std::path::Path::new(&name)
                        .file_name()
                        .map(|f| f.to_os_string())
                        .unwrap_or_else(|| "attachment".into());
                    let path = output.clone().unwrap_or_else(|| PathBuf::from(safe));
                    std::fs::write(&path, bytes)?;
                    info(&format!("Saved to {}.", path.display()));
                }
                AttachmentCmd::Delete { item, attachment } => {
                    v.delete_attachment(item, attachment).await?;
                    info("Attachment deleted.");
                }
            }
        }
        Command::Emergency(cmd) => {
            let v = open(&settings, &cli).await?;
            match cmd {
                EmergencyCmd::List => emit(if fmt == Format::Table { Format::Json } else { fmt }, &v.emergency_list().await?, &[])?,
                EmergencyCmd::Invite { email, access_type, wait_days } => {
                    v.emergency_invite(email, access_type, *wait_days).await?;
                    info("Invitation sent.");
                }
                EmergencyCmd::Delete { id } => v.emergency_delete(id).await?,
                EmergencyCmd::Initiate { id } => v.emergency_initiate(id).await?,
                EmergencyCmd::Approve { id } => v.emergency_approve(id).await?,
                EmergencyCmd::Reject { id } => v.emergency_reject(id).await?,
            }
        }
        Command::Run(args) => {
            let v = open(&settings, &cli).await?;
            let env = args.env.iter().map(|e| EnvMapping::parse(e)).collect::<Result<Vec<_>>>()?;
            let (program, rest) = args.command.split_first().ok_or_else(|| VwError::invalid("missing command"))?;
            let res = v
                .run_with_secrets(&ExecOptions {
                    program: program.clone(),
                    args: rest.to_vec(),
                    env,
                    inject_items: args.items.clone(),
                    cwd: args.cwd.clone(),
                    capture: false,
                    timeout_secs: None,
                    scrub: false,
                })
                .await?;
            return Ok(res.exit_code.unwrap_or(1));
        }
        Command::Template(args) => {
            let v = open(&settings, &cli).await?;
            let text = if args.file == "-" {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)?;
                s
            } else {
                std::fs::read_to_string(&args.file)?
            };
            let rendered = v.render_template(&text)?;
            write_output(&args.output, rendered.as_bytes())?;
        }
        Command::Env(args) => {
            let v = open(&settings, &cli).await?;
            let vars = v.env_for_items(&args.items)?;
            if args.shell == "json" {
                let m: serde_json::Map<String, serde_json::Value> = vars
                    .iter()
                    .map(|(k, val)| (k.clone(), serde_json::Value::String(val.to_string())))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&m)?);
            } else {
                for (k, val) in &vars {
                    println!("{}", shell_quote(&args.shell, k, val));
                }
            }
        }
        Command::Generate(cmd) => match cmd {
            GenerateCmd::Password {
                length,
                no_uppercase,
                no_lowercase,
                no_digits,
                no_special,
                avoid_ambiguous,
                min_digits,
                min_special,
            } => {
                let p = generator::generate_password(&PasswordOptions {
                    length: *length,
                    uppercase: !no_uppercase,
                    lowercase: !no_lowercase,
                    digits: !no_digits,
                    special: !no_special,
                    avoid_ambiguous: *avoid_ambiguous,
                    min_digits: *min_digits,
                    min_special: *min_special,
                })?;
                println!("{p}");
            }
            GenerateCmd::Passphrase {
                words,
                separator,
                capitalize,
                include_number,
            } => {
                println!(
                    "{}",
                    generator::generate_passphrase(&PassphraseOptions {
                        words: *words,
                        separator: separator.clone(),
                        capitalize: *capitalize,
                        include_number: *include_number,
                    })?
                );
            }
        },
        Command::Mcp(args) => {
            if let Some(http) = args.http_config() {
                crate::mcp::serve_http(settings, args.policy(), cli.offline, http).await?;
            } else {
                crate::mcp::serve(settings, args.policy(), cli.offline).await?;
            }
        }
    }
    Ok(0)
}

async fn item_cmd(settings: &Settings, cli: &Cli, cmd: &ItemCmd) -> Result<()> {
    let fmt = cli.format;
    let mut v = open(settings, cli).await?;
    match cmd {
        ItemCmd::List(a) => {
            let filter = ItemFilter {
                search: a.search.clone(),
                url: a.url.clone(),
                folder: a.folder.clone(),
                organization: a.org.clone(),
                collection: a.collection.clone(),
                item_type: a.item_type.as_deref().map(parse_item_type).transpose()?,
                favorites_only: a.favorites,
                trash: a.trash,
            };
            if a.full {
                let views: Vec<_> = v.list_ciphers(&filter)?.into_iter().map(|c| v.view_of(c)).collect();
                emit(if fmt == Format::Table { Format::Json } else { fmt }, &views, &[])?;
            } else {
                emit(fmt, &v.list_summaries(&filter)?, &item_columns())?;
            }
        }
        ItemCmd::Search { query, full } => {
            let filter = ItemFilter {
                search: Some(query.clone()),
                ..Default::default()
            };
            if *full {
                let views: Vec<_> = v.list_ciphers(&filter)?.into_iter().map(|c| v.view_of(c)).collect();
                emit(if fmt == Format::Table { Format::Json } else { fmt }, &views, &[])?;
            } else {
                emit(fmt, &v.list_summaries(&filter)?, &item_columns())?;
            }
        }
        ItemCmd::Get { item, trash } => emit(fmt, &v.get_item(item, *trash)?, &[])?,
        ItemCmd::Field { item, field } => println!("{}", v.get_field(item, field)?),
        ItemCmd::Totp { item } => println!("{}", v.get_totp(item)?.code),
        ItemCmd::Create { name, item_type, fields } => {
            let input = fields.to_input(Some(item_type.clone()), Some(name.clone()), vec![])?;
            emit(fmt, &v.create_item(&input).await?, &[])?;
        }
        ItemCmd::Edit {
            item,
            name,
            remove_fields,
            fields,
        } => {
            let input = fields.to_input(None, name.clone(), remove_fields.clone())?;
            emit(fmt, &v.edit_item(item, &input).await?, &[])?;
        }
        ItemCmd::Delete { item, permanent } => {
            let id = v.delete_item(item, *permanent).await?;
            info(&format!("{} item {id}.", if *permanent { "Permanently deleted" } else { "Trashed" }));
        }
        ItemCmd::Restore { item } => emit(fmt, &v.restore_item(item).await?, &[])?,
        ItemCmd::Move { item, folder } => emit(fmt, &v.move_item(item, folder).await?, &[])?,
        ItemCmd::Share { item, org, collections } => emit(fmt, &v.share_item(item, org, collections).await?, &[])?,
        ItemCmd::Trash => emit(fmt, &v.list_trash()?, &item_columns())?,
    }
    Ok(())
}

async fn org_cmd(settings: &Settings, cli: &Cli, cmd: &OrgCmd) -> Result<()> {
    let fmt = cli.format;
    let mut v = open(settings, cli).await?;
    match cmd {
        OrgCmd::List => emit(
            fmt,
            &v.list_orgs(),
            &[("ID", "id"), ("NAME", "name"), ("ROLE", "role"), ("STATUS", "status")],
        )?,
        OrgCmd::Collections { org } => emit(
            fmt,
            &v.list_collections(org.as_deref())?,
            &[("ID", "id"), ("NAME", "name"), ("ORG", "organizationName"), ("READONLY", "readOnly")],
        )?,
        OrgCmd::CollectionCreate { org, name } => emit(fmt, &v.create_collection(org, name).await?, &[])?,
        OrgCmd::CollectionRename { org, collection, new_name } => {
            let id = v.rename_collection(org, collection, new_name).await?;
            info(&format!("Renamed collection {id}."));
        }
        OrgCmd::CollectionDelete { org, collection } => {
            let id = v.delete_collection(org, collection).await?;
            info(&format!("Deleted collection {id}."));
        }
        OrgCmd::Members { org } => emit(
            fmt,
            &v.org_members(org).await?,
            &[("ID", "id"), ("EMAIL", "email"), ("NAME", "name"), ("ROLE", "role"), ("STATUS", "status")],
        )?,
        OrgCmd::Invite {
            org,
            emails,
            role,
            access_all,
            collections,
        } => {
            let cols = collections
                .iter()
                .map(|c| {
                    let mut parts = c.split(':');
                    let name = parts.next().unwrap_or_default().to_string();
                    let flags: Vec<&str> = parts.collect();
                    MemberCollection {
                        collection: name,
                        read_only: flags.contains(&"ro"),
                        hide_passwords: flags.contains(&"hide"),
                    }
                })
                .collect::<Vec<_>>();
            v.invite_member(org, emails, role, *access_all, &cols).await?;
            info("Invitation sent.");
        }
        OrgCmd::Confirm { org, member } => {
            v.confirm_member(org, member).await?;
            info("Member confirmed.");
        }
        OrgCmd::Reinvite { org, member } => {
            v.reinvite_member(org, member).await?;
            info("Invitation re-sent.");
        }
        OrgCmd::RemoveMember { org, member } => {
            v.remove_member(org, member).await?;
            info("Member removed.");
        }
        OrgCmd::Policies { org } => emit(if fmt == Format::Table { Format::Json } else { fmt }, &v.org_policies(org).await?, &[])?,
    }
    Ok(())
}

async fn send_cmd(settings: &Settings, cli: &Cli, cmd: &SendCmd) -> Result<()> {
    let fmt = cli.format;
    if let SendCmd::Receive { url, password, output } = cmd {
        let r = receive_send(settings, url, password.as_deref()).await?;
        info(&format!("Send: {}", r.name));
        if let Some(t) = &r.text {
            println!("{t}");
        }
        if let (Some(name), Some(bytes)) = (&r.file_name, &r.file_bytes) {
            let safe = std::path::Path::new(name)
                .file_name()
                .map(|f| f.to_os_string())
                .unwrap_or_else(|| "send-file".into());
            let path = output.clone().unwrap_or_else(|| PathBuf::from(safe));
            std::fs::write(&path, bytes)?;
            info(&format!("File saved to {}.", path.display()));
        }
        return Ok(());
    }
    let mut v = open(settings, cli).await?;
    let cols = [("ID", "id"), ("NAME", "name"), ("TYPE", "typeName"), ("ACCESSES", "accessCount"), ("DELETES", "deletionDate")];
    match cmd {
        SendCmd::List => emit(fmt, &v.list_sends()?, &cols)?,
        SendCmd::Get { send } => emit(fmt, &v.get_send(send)?, &[])?,
        SendCmd::Create { send_type, fields } => emit(fmt, &v.create_send(&fields.to_input(Some(send_type.clone()))).await?, &[])?,
        SendCmd::Edit { send, fields } => emit(fmt, &v.update_send(send, &fields.to_input(None)).await?, &[])?,
        SendCmd::Delete { send } => {
            let id = v.delete_send(send).await?;
            info(&format!("Deleted send {id}."));
        }
        SendCmd::RemovePassword { send } => emit(fmt, &v.remove_send_password(send).await?, &[])?,
        SendCmd::Receive { .. } => {}
    }
    Ok(())
}
