//! Folder endpoints.

use super::ApiClient;
use crate::error::Result;
use serde_json::{json, Value};

impl ApiClient {
    pub async fn create_folder(&self, enc_name: &str) -> Result<Value> {
        self.post("/folders", &json!({ "name": enc_name })).await
    }

    pub async fn update_folder(&self, id: &str, enc_name: &str) -> Result<Value> {
        self.put(&format!("/folders/{id}"), &json!({ "name": enc_name })).await
    }

    pub async fn delete_folder(&self, id: &str) -> Result<()> {
        self.delete(&format!("/folders/{id}")).await?;
        Ok(())
    }
}
