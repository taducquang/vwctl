//! Emergency access operations.

use super::Vault;
use crate::error::Result;
use serde_json::{json, Value};

impl Vault {
    /// Emergency contacts (`trusted`) and users who named the caller as contact (`granted`).
    pub async fn emergency_list(&self) -> Result<Value> {
        let trusted = self.client.emergency_trusted().await?;
        let granted = self.client.emergency_granted().await?;
        self.policy.audit("emergency_list", "-", true, "");
        Ok(json!({ "trusted": trusted, "granted": granted }))
    }

    /// `access_type`: `view` or `takeover`.
    pub async fn emergency_invite(&self, email: &str, access_type: &str, wait_time_days: u32) -> Result<()> {
        self.policy.check_write("emergency_invite")?;
        let t = match access_type.to_lowercase().as_str() {
            "view" | "0" => 0,
            "takeover" | "1" => 1,
            other => {
                return Err(crate::error::VwError::invalid(format!(
                    "unknown access type '{other}' (use view or takeover)"
                )))
            }
        };
        self.client.emergency_invite(email, t, wait_time_days).await?;
        self.policy.audit("emergency_invite", email, true, "");
        Ok(())
    }

    pub async fn emergency_delete(&self, id: &str) -> Result<()> {
        self.policy.check_write("emergency_delete")?;
        self.client.emergency_delete(id).await?;
        self.policy.audit("emergency_delete", id, true, "");
        Ok(())
    }

    pub async fn emergency_initiate(&self, id: &str) -> Result<()> {
        self.policy.check_write("emergency_initiate")?;
        self.client.emergency_initiate(id).await?;
        self.policy.audit("emergency_initiate", id, true, "");
        Ok(())
    }

    pub async fn emergency_approve(&self, id: &str) -> Result<()> {
        self.policy.check_write("emergency_approve")?;
        self.client.emergency_approve(id).await?;
        self.policy.audit("emergency_approve", id, true, "");
        Ok(())
    }

    pub async fn emergency_reject(&self, id: &str) -> Result<()> {
        self.policy.check_write("emergency_reject")?;
        self.client.emergency_reject(id).await?;
        self.policy.audit("emergency_reject", id, true, "");
        Ok(())
    }
}
