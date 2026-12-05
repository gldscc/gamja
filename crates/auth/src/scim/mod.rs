//! SCIM 2.0 User/Group provisioning, bearer token management, and live RBAC enrichment.

mod cache;
mod directory;
mod groups;
mod http;
mod types;
mod users;

pub(crate) use cache::ScimDirectoryCache;
pub(crate) use directory::matches_scim_user;
pub use types::{
    DirectorySnapshot, ScimConfig, ScimEnrichment, ScimGroupMember, ScimGroupRecord,
    ScimTokenIssued, ScimTokenSummary, ScimUserRecord, ScimUserSummary,
};

use crate::Authority;
use ::http::Method;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use model::{Error, Result};

pub(super) const SCIM_USERS: &str = "auth/v1/scim/user/";
pub(super) const SCIM_GROUPS: &str = "auth/v1/scim/group/";
pub(super) const SCIM_TOKENS: &str = "auth/v1/scim/token/";
pub(super) const SCIM_SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const SCIM_SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub(super) const SCIM_SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub(super) const SCIM_SCHEMA_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

impl Authority {
    pub(crate) async fn handle_scim(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        auth_header: Option<&str>,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        let _permit = self.enter()?;
        self.verify_scim_bearer(auth_header).await?;
        let sub = path.strip_prefix("/scim/v2").ok_or(Error::NotFound)?;
        match (method, sub) {
            (&Method::GET, "/ServiceProviderConfig") => http::service_provider_config(),
            (&Method::GET, "/ResourceTypes") => http::resource_types(),
            (&Method::GET, "/Schemas") => http::schemas(),
            (&Method::GET, "/Users") => self.scim_list_users(query).await,
            (&Method::POST, "/Users") => self.scim_create_user(body_bytes).await,
            (&Method::GET, p) if p.starts_with("/Users/") => {
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_get_user(id).await
            }
            (&Method::PUT, p) if p.starts_with("/Users/") => {
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_replace_user(id, body_bytes).await
            }
            (&Method::PATCH, p) if p.starts_with("/Users/") => {
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_patch_user(id, body_bytes).await
            }
            (&Method::DELETE, p) if p.starts_with("/Users/") => {
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_delete_user(id).await
            }
            (&Method::GET, "/Groups") => self.scim_list_groups(query).await,
            (&Method::POST, "/Groups") => self.scim_create_group(body_bytes).await,
            (&Method::GET, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_get_group(id).await
            }
            (&Method::PUT, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_replace_group(id, body_bytes).await
            }
            (&Method::PATCH, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_patch_group(id, body_bytes).await
            }
            (&Method::DELETE, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_delete_group(id).await
            }
            _ => Err(Error::NotFound),
        }
    }
}
