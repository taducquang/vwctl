//! Access policy guardrails applied to AI / MCP usage.

use crate::error::{Result, VwError};
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;

/// Restrictions that can be applied to a vault session (primarily for the MCP server).
#[derive(Debug, Clone, Default)]
pub struct AccessPolicy {
    /// Reject every operation that modifies the vault.
    pub read_only: bool,
    /// Replace secrets (passwords, TOTP seeds, card numbers, ...) with a mask in returned items.
    pub mask_secrets: bool,
    /// Only expose items in these folders (names or ids). Empty = no restriction.
    pub allow_folders: Vec<String>,
    /// Only expose items belonging to these organizations (names or ids). Empty = no restriction.
    pub allow_orgs: Vec<String>,
    /// Disable `run_with_secrets` / process execution.
    pub disable_exec: bool,
    /// Append a JSONL audit trail of every action (never contains secret values).
    pub audit_log: Option<PathBuf>,
}

#[derive(Serialize)]
struct AuditRecord<'a> {
    timestamp: String,
    action: &'a str,
    target: &'a str,
    allowed: bool,
    reason: &'a str,
}

impl AccessPolicy {
    pub fn unrestricted() -> Self {
        Self::default()
    }

    pub fn check_write(&self, action: &str) -> Result<()> {
        if self.read_only {
            self.audit(action, "-", false, "read-only mode");
            return Err(VwError::Policy(format!(
                "'{action}' is disabled because the server runs in read-only mode"
            )));
        }
        Ok(())
    }

    pub fn check_exec(&self, action: &str) -> Result<()> {
        if self.disable_exec {
            self.audit(action, "-", false, "execution disabled");
            return Err(VwError::Policy(format!(
                "'{action}' is disabled because command execution is turned off"
            )));
        }
        Ok(())
    }

    /// Whether the folder/org restrictions allow access to an item.
    /// `folder_id`/`folder_name` and `org_id`/`org_name` describe the item's location.
    pub fn allows_item(
        &self,
        folder_id: Option<&str>,
        folder_name: Option<&str>,
        org_id: Option<&str>,
        org_name: Option<&str>,
    ) -> bool {
        let matches = |list: &[String], id: Option<&str>, name: Option<&str>| -> bool {
            list.iter().any(|a| {
                id.is_some_and(|i| i.eq_ignore_ascii_case(a))
                    || name.is_some_and(|n| n.eq_ignore_ascii_case(a))
            })
        };
        let folder_ok = self.allow_folders.is_empty() || matches(&self.allow_folders, folder_id, folder_name);
        let org_ok = self.allow_orgs.is_empty() || matches(&self.allow_orgs, org_id, org_name);
        // When both restrictions are configured an item passes if it satisfies either one.
        match (self.allow_folders.is_empty(), self.allow_orgs.is_empty()) {
            (true, true) => true,
            (false, true) => folder_ok,
            (true, false) => org_ok,
            (false, false) => folder_ok || org_ok,
        }
    }

    pub fn has_scope_restrictions(&self) -> bool {
        !self.allow_folders.is_empty() || !self.allow_orgs.is_empty()
    }

    /// Append an audit record. Failures to write the log are reported on stderr but never abort.
    pub fn audit(&self, action: &str, target: &str, allowed: bool, reason: &str) {
        let Some(path) = &self.audit_log else { return };
        let rec = AuditRecord {
            timestamp: chrono::Utc::now().to_rfc3339(),
            action,
            target,
            allowed,
            reason,
        };
        let Ok(line) = serde_json::to_string(&rec) else { return };
        let res = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| writeln!(f, "{line}"));
        if let Err(e) = res {
            eprintln!("vwctl: failed to write audit log: {e}");
        }
    }
}
