//! Organization, collection, member and policy endpoints.

use super::{list_data, ApiClient};
use crate::error::Result;
use serde_json::{json, Value};

impl ApiClient {
    pub async fn org_details(&self, org_id: &str) -> Result<Value> {
        self.get(&format!("/organizations/{org_id}")).await
    }

    /// Collections the caller can manage in an organization (names are encrypted with the org key).
    pub async fn org_collections(&self, org_id: &str) -> Result<Vec<Value>> {
        Ok(list_data(self.get(&format!("/organizations/{org_id}/collections")).await?))
    }

    pub async fn create_collection(&self, org_id: &str, enc_name: &str) -> Result<Value> {
        self.post(
            &format!("/organizations/{org_id}/collections"),
            &json!({ "name": enc_name, "groups": [], "users": [] }),
        )
        .await
    }

    pub async fn update_collection(&self, org_id: &str, collection_id: &str, enc_name: &str) -> Result<Value> {
        self.put(
            &format!("/organizations/{org_id}/collections/{collection_id}"),
            &json!({ "name": enc_name, "groups": [], "users": [] }),
        )
        .await
    }

    pub async fn delete_collection(&self, org_id: &str, collection_id: &str) -> Result<()> {
        self.delete(&format!("/organizations/{org_id}/collections/{collection_id}")).await?;
        Ok(())
    }

    pub async fn org_members(&self, org_id: &str) -> Result<Vec<Value>> {
        Ok(list_data(self.get(&format!("/organizations/{org_id}/users")).await?))
    }

    pub async fn invite_member(
        &self,
        org_id: &str,
        emails: &[String],
        role: u8,
        access_all: bool,
        collections: &[Value],
    ) -> Result<()> {
        self.post(
            &format!("/organizations/{org_id}/users/invite"),
            &json!({
                "emails": emails,
                "type": role,
                "accessAll": access_all,
                "collections": collections,
                "groups": [],
            }),
        )
        .await?;
        Ok(())
    }

    pub async fn remove_member(&self, org_id: &str, member_id: &str) -> Result<()> {
        self.delete(&format!("/organizations/{org_id}/users/{member_id}")).await?;
        Ok(())
    }

    pub async fn reinvite_member(&self, org_id: &str, member_id: &str) -> Result<()> {
        self.post(&format!("/organizations/{org_id}/users/{member_id}/reinvite"), &json!({})).await?;
        Ok(())
    }

    /// Public key (base64 SPKI DER) of a user, used to confirm an accepted member.
    pub async fn user_public_key(&self, user_id: &str) -> Result<Value> {
        self.get(&format!("/users/{user_id}/public-key")).await
    }

    pub async fn confirm_member(&self, org_id: &str, member_id: &str, enc_org_key: &str) -> Result<()> {
        self.post(
            &format!("/organizations/{org_id}/users/{member_id}/confirm"),
            &json!({ "key": enc_org_key }),
        )
        .await?;
        Ok(())
    }

    pub async fn org_policies(&self, org_id: &str) -> Result<Vec<Value>> {
        Ok(list_data(self.get(&format!("/organizations/{org_id}/policies")).await?))
    }
}
