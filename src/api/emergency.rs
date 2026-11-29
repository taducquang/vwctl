//! Emergency access endpoints.

use super::{list_data, ApiClient};
use crate::error::Result;
use serde_json::{json, Value};

impl ApiClient {
    /// Contacts the user has designated as emergency contacts.
    pub async fn emergency_trusted(&self) -> Result<Vec<Value>> {
        Ok(list_data(self.get("/emergency-access/trusted").await?))
    }

    /// Users who have designated the caller as their emergency contact.
    pub async fn emergency_granted(&self) -> Result<Vec<Value>> {
        Ok(list_data(self.get("/emergency-access/granted").await?))
    }

    /// `access_type`: 0 = view, 1 = takeover.
    pub async fn emergency_invite(&self, email: &str, access_type: u8, wait_time_days: u32) -> Result<()> {
        self.post(
            "/emergency-access/invite",
            &json!({ "email": email, "type": access_type, "waitTimeDays": wait_time_days }),
        )
        .await?;
        Ok(())
    }

    pub async fn emergency_delete(&self, id: &str) -> Result<()> {
        self.delete(&format!("/emergency-access/{id}")).await?;
        Ok(())
    }

    pub async fn emergency_initiate(&self, id: &str) -> Result<()> {
        self.post(&format!("/emergency-access/{id}/initiate"), &json!({})).await?;
        Ok(())
    }

    pub async fn emergency_approve(&self, id: &str) -> Result<()> {
        self.post(&format!("/emergency-access/{id}/approve"), &json!({})).await?;
        Ok(())
    }

    pub async fn emergency_reject(&self, id: &str) -> Result<()> {
        self.post(&format!("/emergency-access/{id}/reject"), &json!({})).await?;
        Ok(())
    }
}
