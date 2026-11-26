//! SCIM 2.0 User/Group provisioning, bearer token management, and live RBAC enrichment.
use crate::{
    Authority,
    identity::Identity,
    records::{self, Kind},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{StateCondition, StateMutation};
use http::Method;
use http_body_util::Full;
use hyper::Response;
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const SCIM_USERS: &str = "auth/v1/scim/user/";
const SCIM_GROUPS: &str = "auth/v1/scim/group/";
const SCIM_TOKENS: &str = "auth/v1/scim/token/";
const SCIM_SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCIM_SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SCIM_SCHEMA_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

#[derive(Clone, Default)]
pub struct ScimConfig {
    pub enabled: bool,
    pub static_bearer_token: Option<Zeroizing<String>>,
    pub max_users: u64,
    pub max_groups: u64,
    pub max_tokens: u64,
}

impl ScimConfig {
    pub fn new() -> Self {
        Self {
            enabled: false,
            static_bearer_token: None,
            max_users: 512,
            max_groups: 128,
            max_tokens: 16,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_users == 0
            || self.max_users > 4096
            || self.max_groups == 0
            || self.max_groups > 512
            || self.max_tokens == 0
            || self.max_tokens > 64
            || self
                .static_bearer_token
                .as_ref()
                .is_some_and(|t| t.len() < 16 || t.len() > 256)
        {
            return Err(Error::InvalidArgument("invalid SCIM configuration bounds"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimUserRecord {
    pub id: String,
    #[serde(default)]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    pub active: bool,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimGroupMember {
    pub value: String,
    #[serde(default)]
    pub display: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimGroupRecord {
    pub id: String,
    #[serde(default)]
    pub external_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub members: Vec<ScimGroupMember>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScimTokenRecord {
    id: String,
    name: String,
    prefix: String,
    hash: String,
    created_at: u64,
    revoked: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimTokenSummary {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub created_at: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimTokenIssued {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub token: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DirectorySnapshot {
    pub scim_enabled: bool,
    pub users: Vec<ScimUserSummary>,
    pub groups: Vec<ScimGroupRecord>,
    pub tokens: Vec<ScimTokenSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimUserSummary {
    pub id: String,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub active: bool,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub updated_at: u64,
}

#[derive(Clone, Debug)]
pub struct ScimEnrichment {
    pub user_id: String,
    pub active: bool,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
}

#[derive(Deserialize)]
struct ScimEmailInput {
    value: String,
    #[serde(default)]
    primary: bool,
}

#[derive(Deserialize)]
struct ScimRoleInput {
    value: String,
}

#[derive(Deserialize)]
struct ScimUserInput {
    #[serde(rename = "userName")]
    user_name: String,
    #[serde(rename = "externalId", default)]
    external_id: Option<String>,
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
    #[serde(default = "default_active")]
    active: bool,
    #[serde(default)]
    emails: Vec<ScimEmailInput>,
    #[serde(default)]
    roles: Vec<ScimRoleInput>,
    #[serde(default)]
    groups: Vec<ScimGroupMember>,
}

#[derive(Deserialize)]
struct ScimGroupInput {
    #[serde(rename = "displayName")]
    display_name: String,
    #[serde(rename = "externalId", default)]
    external_id: Option<String>,
    #[serde(default)]
    members: Vec<ScimGroupMember>,
}

#[derive(Deserialize)]
struct ScimPatchRequest {
    #[serde(default)]
    schemas: Vec<String>,
    #[serde(rename = "Operations", default)]
    operations: Vec<ScimPatchOp>,
}

#[derive(Deserialize)]
struct ScimPatchOp {
    op: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: serde_json::Value,
}

fn default_active() -> bool {
    true
}

impl Authority {
    pub(crate) async fn verify_scim_bearer(&self, auth_header: Option<&str>) -> Result<()> {
        if !self.config.scim.enabled {
            return Err(Error::NotFound);
        }
        let header = auth_header.ok_or(Error::Unauthorized)?;
        let (scheme, token) = header.split_once(' ').ok_or(Error::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("bearer") || token.len() < 16 || token.len() > 256 {
            return Err(Error::Unauthorized);
        }
        if let Some(static_tok) = &self.config.scim.static_bearer_token {
            let a = self.signature("scim-static", token.as_bytes());
            let b = self.signature("scim-static", static_tok.as_bytes());
            if crate::saml::xml::constant_time_eq(&a, &b) {
                return Ok(());
            }
        }
        let page = self.list(SCIM_TOKENS, None, 64).await?;
        let candidate = URL_SAFE_NO_PAD.encode(self.signature("scim-token", token.as_bytes()));
        for key in page.keys {
            if let Some((record, _)) = self.json::<ScimTokenRecord>(key).await?
                && !record.revoked
                && crate::saml::xml::constant_time_eq(record.hash.as_bytes(), candidate.as_bytes())
            {
                return Ok(());
            }
        }
        Err(Error::Unauthorized)
    }

    pub(crate) async fn load_all_scim_users(&self) -> Result<Vec<ScimUserRecord>> {
        let mut users = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.list(SCIM_USERS, cursor, 128).await?;
            for key in page.keys {
                if let Some((u, _)) = self.json::<ScimUserRecord>(key).await? {
                    users.push(u);
                }
            }
            if page.next_cursor.is_none() || users.len() >= 4096 {
                break;
            }
            cursor = page.next_cursor;
        }
        Ok(users)
    }

    pub(crate) async fn load_all_scim_groups(&self) -> Result<Vec<ScimGroupRecord>> {
        let mut groups = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.list(SCIM_GROUPS, cursor, 128).await?;
            for key in page.keys {
                if let Some((g, _)) = self.json::<ScimGroupRecord>(key).await? {
                    groups.push(g);
                }
            }
            if page.next_cursor.is_none() || groups.len() >= 512 {
                break;
            }
            cursor = page.next_cursor;
        }
        Ok(groups)
    }

    pub(crate) async fn scim_enrichment(
        &self,
        identity: &Identity,
    ) -> Result<Option<ScimEnrichment>> {
        let users = self.load_all_scim_users().await?;
        if users.is_empty() {
            return Ok(None);
        }
        let matched = users.into_iter().find(|u| {
            u.external_id.as_deref() == Some(identity.subject.as_str())
                || u.user_name == identity.subject
                || (identity.email.is_some() && u.email == identity.email)
        });
        let Some(user) = matched else {
            return Ok(None);
        };
        let all_groups = self.load_all_scim_groups().await?;
        let mut groups = user.groups.clone();
        for grp in all_groups {
            if grp
                .members
                .iter()
                .any(|m| m.value == user.id || m.value == user.user_name)
                && !groups.contains(&grp.display_name)
            {
                groups.push(grp.display_name);
            }
        }
        Ok(Some(ScimEnrichment {
            user_id: user.id,
            active: user.active,
            display_name: user.display_name,
            email: user.email,
            groups,
            roles: user.roles,
        }))
    }

    pub(crate) async fn scim_enrichment_by_id(
        &self,
        user_id: &str,
    ) -> Result<Option<(ScimUserRecord, ScimEnrichment)>> {
        let key = format!("{SCIM_USERS}{user_id}");
        let Some((user, _)) = self.json::<ScimUserRecord>(key).await? else {
            return Ok(None);
        };
        let all_groups = self.load_all_scim_groups().await?;
        let mut groups = user.groups.clone();
        for grp in all_groups {
            if grp
                .members
                .iter()
                .any(|m| m.value == user.id || m.value == user.user_name)
                && !groups.contains(&grp.display_name)
            {
                groups.push(grp.display_name);
            }
        }
        let enrichment = ScimEnrichment {
            user_id: user.id.clone(),
            active: user.active,
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            groups,
            roles: user.roles.clone(),
        };
        Ok(Some((user, enrichment)))
    }

    pub async fn list_directory(&self, cookie: &str) -> Result<DirectorySnapshot> {
        let _permit = self.enter()?;
        self.require_resource(cookie, None, "rbac", "get", "policy")
            .await?;
        let users_raw = self.load_all_scim_users().await?;
        let groups = self.load_all_scim_groups().await?;
        let users = users_raw
            .into_iter()
            .map(|u| {
                let mut effective_groups = u.groups.clone();
                for g in &groups {
                    if g.members
                        .iter()
                        .any(|m| m.value == u.id || m.value == u.user_name)
                        && !effective_groups.contains(&g.display_name)
                    {
                        effective_groups.push(g.display_name.clone());
                    }
                }
                ScimUserSummary {
                    id: u.id,
                    external_id: u.external_id,
                    user_name: u.user_name,
                    display_name: u.display_name,
                    email: u.email,
                    active: u.active,
                    groups: effective_groups,
                    roles: u.roles,
                    updated_at: u.updated_at,
                }
            })
            .collect();
        let page = self.list(SCIM_TOKENS, None, 64).await?;
        let mut tokens = Vec::new();
        for key in page.keys {
            if let Some((t, _)) = self.json::<ScimTokenRecord>(key).await? {
                tokens.push(ScimTokenSummary {
                    id: t.id,
                    name: t.name,
                    prefix: t.prefix,
                    created_at: t.created_at,
                    revoked: t.revoked,
                });
            }
        }
        Ok(DirectorySnapshot {
            scim_enabled: self.config.scim.enabled,
            users,
            groups,
            tokens,
        })
    }

    pub async fn issue_scim_token(
        &self,
        cookie: &str,
        csrf: &str,
        name: &str,
    ) -> Result<ScimTokenIssued> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "update", "policy")
            .await?;
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid SCIM token name"));
        }
        let id = format!("tok_{}", &crate::random(12)?[..12]);
        let secret = format!("scim_{}", crate::random(32)?);
        let prefix = secret.chars().take(12).collect::<String>();
        let hash = URL_SAFE_NO_PAD.encode(self.signature("scim-token", secret.as_bytes()));
        let created_at = crate::now()?;
        let record = ScimTokenRecord {
            id: id.clone(),
            name: name.to_owned(),
            prefix: prefix.clone(),
            hash,
            created_at,
            revoked: false,
        };
        self.create_counted(
            Kind::ScimToken,
            format!("{SCIM_TOKENS}{id}"),
            &record,
            self.config.scim.max_tokens,
        )
        .await?;
        Ok(ScimTokenIssued {
            id,
            name: name.to_owned(),
            prefix,
            token: secret,
            created_at,
        })
    }

    pub async fn revoke_scim_token(&self, cookie: &str, csrf: &str, id: &str) -> Result<()> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "update", "policy")
            .await?;
        validate_scim_id(id)?;
        let key = format!("{SCIM_TOKENS}{id}");
        let (mut record, raw) = self
            .json::<ScimTokenRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        record.revoked = true;
        self.apply(vec![StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&record)?),
        }])
        .await
    }

    pub async fn set_scim_user_active(
        &self,
        cookie: &str,
        csrf: &str,
        id: &str,
        active: bool,
    ) -> Result<()> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "update", "policy")
            .await?;
        validate_scim_id(id)?;
        let key = format!("{SCIM_USERS}{id}");
        let (mut record, raw) = self
            .json::<ScimUserRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        record.active = active;
        record.updated_at = crate::now()?;
        self.apply(vec![StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&record)?),
        }])
        .await
    }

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
            (&Method::GET, "/ServiceProviderConfig") => scim_json(
                200,
                &serde_json::json!({
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                    "patch": { "supported": true },
                    "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
                    "filter": { "supported": true, "maxResults": 128 },
                    "changePassword": { "supported": false },
                    "sort": { "supported": false },
                    "etag": { "supported": false },
                    "authenticationSchemes": [{
                        "type": "oauthbearertoken",
                        "name": "OAuth Bearer Token",
                        "description": "Bearer token authentication for SCIM 2.0 provisioning"
                    }]
                }),
            ),
            (&Method::GET, "/ResourceTypes") => scim_json(
                200,
                &serde_json::json!({
                    "schemas": [SCIM_SCHEMA_LIST],
                    "totalResults": 2,
                    "Resources": [
                        {
                            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                            "id": "User",
                            "name": "User",
                            "endpoint": "/Users",
                            "schema": SCIM_SCHEMA_USER
                        },
                        {
                            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                            "id": "Group",
                            "name": "Group",
                            "endpoint": "/Groups",
                            "schema": SCIM_SCHEMA_GROUP
                        }
                    ]
                }),
            ),
            (&Method::GET, "/Schemas") => scim_json(
                200,
                &serde_json::json!({
                    "schemas": [SCIM_SCHEMA_LIST],
                    "totalResults": 2,
                    "Resources": [
                        { "id": SCIM_SCHEMA_USER, "name": "User" },
                        { "id": SCIM_SCHEMA_GROUP, "name": "Group" }
                    ]
                }),
            ),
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

    async fn scim_list_users(&self, query: &str) -> Result<Response<Full<Bytes>>> {
        let mut users = self.load_all_scim_users().await?;
        let params = crate::http::form(query.as_bytes())?;
        if let Some(filter) = params.get("filter")
            && let Some((field, val)) = parse_scim_eq_filter(filter)
        {
            users.retain(|u| match field {
                "userName" => u.user_name == val,
                "externalId" => u.external_id.as_deref() == Some(val),
                _ => false,
            });
        }
        let groups = self.load_all_scim_groups().await?;
        let resources: Vec<_> = users.iter().map(|u| user_to_scim(u, &groups)).collect();
        scim_json(
            200,
            &serde_json::json!({
                "schemas": [SCIM_SCHEMA_LIST],
                "totalResults": resources.len(),
                "startIndex": 1,
                "itemsPerPage": resources.len(),
                "Resources": resources,
            }),
        )
    }

    async fn scim_get_user(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let (user, _) = self
            .json::<ScimUserRecord>(format!("{SCIM_USERS}{id}"))
            .await?
            .ok_or(Error::NotFound)?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &user_to_scim(&user, &groups))
    }

    async fn scim_create_user(&self, body_bytes: &[u8]) -> Result<Response<Full<Bytes>>> {
        let input: ScimUserInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM User JSON"))?;
        validate_scim_text(&input.user_name, 256)?;
        if let Some(ext) = &input.external_id {
            validate_scim_text(ext, 256)?;
        }
        let existing = self.load_all_scim_users().await?;
        if existing.iter().any(|u| u.user_name == input.user_name) {
            return scim_error(409, "uniqueness", "userName already provisioned");
        }
        let id = format!("usr_{}", &crate::random(12)?[..12]);
        let record = input_to_user_record(id.clone(), input, crate::now()?)?;
        self.create_counted(
            Kind::ScimUser,
            format!("{SCIM_USERS}{id}"),
            &record,
            self.config.scim.max_users,
        )
        .await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(201, &user_to_scim(&record, &groups))
    }

    async fn scim_replace_user(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let key = format!("{SCIM_USERS}{id}");
        let (_, raw) = self
            .json::<ScimUserRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        let input: ScimUserInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM User JSON"))?;
        validate_scim_text(&input.user_name, 256)?;
        let record = input_to_user_record(id.to_owned(), input, crate::now()?)?;
        self.apply(vec![StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&record)?),
        }])
        .await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &user_to_scim(&record, &groups))
    }

    async fn scim_patch_user(&self, id: &str, body_bytes: &[u8]) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let key = format!("{SCIM_USERS}{id}");
        let (mut record, raw) = self
            .json::<ScimUserRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        let patch: ScimPatchRequest = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM PatchOp JSON"))?;
        if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == SCIM_SCHEMA_PATCH) {
            return Err(Error::InvalidArgument("invalid SCIM PatchOp schema"));
        }
        for op in patch.operations {
            let kind = op.op.to_ascii_lowercase();
            let path = op.path.as_deref().unwrap_or("");
            match (kind.as_str(), path) {
                ("replace" | "add", "") if op.value.is_object() => {
                    if let Some(active) = op.value.get("active").and_then(|v| v.as_bool()) {
                        record.active = active;
                    }
                    if let Some(dn) = op.value.get("displayName").and_then(|v| v.as_str()) {
                        validate_scim_text(dn, 256)?;
                        record.display_name = Some(dn.to_owned());
                    }
                    if let Some(em) = op.value.get("emails").and_then(|v| v.as_array())
                        && let Some(first) = em
                            .first()
                            .and_then(|x| x.get("value"))
                            .and_then(|v| v.as_str())
                    {
                        validate_scim_text(first, 256)?;
                        record.email = Some(first.to_owned());
                    }
                    if let Some(roles) = op.value.get("roles").and_then(|v| v.as_array()) {
                        record.roles = roles
                            .iter()
                            .filter_map(|r| {
                                r.get("value").and_then(|v| v.as_str()).map(str::to_owned)
                            })
                            .take(64)
                            .collect();
                    }
                }
                ("replace" | "add", "active") => {
                    record.active = op
                        .value
                        .as_bool()
                        .ok_or(Error::InvalidArgument("active must be boolean"))?;
                }
                ("replace" | "add", "displayName") => {
                    let s = op
                        .value
                        .as_str()
                        .ok_or(Error::InvalidArgument("invalid displayName"))?;
                    validate_scim_text(s, 256)?;
                    record.display_name = Some(s.to_owned());
                }
                ("replace" | "add", "roles") => {
                    if let Some(arr) = op.value.as_array() {
                        let next: Vec<String> = arr
                            .iter()
                            .filter_map(|v| {
                                v.as_str()
                                    .or_else(|| v.get("value").and_then(|x| x.as_str()))
                                    .map(str::to_owned)
                            })
                            .take(64)
                            .collect();
                        if kind == "replace" {
                            record.roles = next;
                        } else {
                            for r in next {
                                if !record.roles.contains(&r) && record.roles.len() < 64 {
                                    record.roles.push(r);
                                }
                            }
                        }
                    }
                }
                ("remove", "displayName") => record.display_name = None,
                ("remove", "roles") => record.roles.clear(),
                _ => {
                    return Err(Error::InvalidArgument(
                        "unsupported SCIM user patch operation",
                    ));
                }
            }
        }
        record.updated_at = crate::now()?;
        self.apply(vec![StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&record)?),
        }])
        .await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &user_to_scim(&record, &groups))
    }

    async fn scim_delete_user(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let key = format!("{SCIM_USERS}{id}");
        let (_, raw) = self
            .json::<ScimUserRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        self.delete_counted(Kind::ScimUser, &key, &raw).await?;
        Ok(scim_empty(204))
    }

    async fn scim_list_groups(&self, query: &str) -> Result<Response<Full<Bytes>>> {
        let mut groups = self.load_all_scim_groups().await?;
        let params = crate::http::form(query.as_bytes())?;
        if let Some(filter) = params.get("filter")
            && let Some((field, val)) = parse_scim_eq_filter(filter)
        {
            groups.retain(|g| match field {
                "displayName" => g.display_name == val,
                "externalId" => g.external_id.as_deref() == Some(val),
                _ => false,
            });
        }
        let resources: Vec<_> = groups.iter().map(group_to_scim).collect();
        scim_json(
            200,
            &serde_json::json!({
                "schemas": [SCIM_SCHEMA_LIST],
                "totalResults": resources.len(),
                "startIndex": 1,
                "itemsPerPage": resources.len(),
                "Resources": resources,
            }),
        )
    }

    async fn scim_get_group(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let (group, _) = self
            .json::<ScimGroupRecord>(format!("{SCIM_GROUPS}{id}"))
            .await?
            .ok_or(Error::NotFound)?;
        scim_json(200, &group_to_scim(&group))
    }

    async fn scim_create_group(&self, body_bytes: &[u8]) -> Result<Response<Full<Bytes>>> {
        let input: ScimGroupInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM Group JSON"))?;
        validate_scim_text(&input.display_name, 128)?;
        if input.members.len() > 256 {
            return Err(Error::InvalidArgument("too many group members"));
        }
        let existing = self.load_all_scim_groups().await?;
        if existing
            .iter()
            .any(|g| g.display_name == input.display_name)
        {
            return scim_error(409, "uniqueness", "displayName already provisioned");
        }
        let id = format!("grp_{}", &crate::random(12)?[..12]);
        let record = ScimGroupRecord {
            id: id.clone(),
            external_id: input.external_id,
            display_name: input.display_name,
            members: input.members,
            updated_at: crate::now()?,
        };
        self.create_counted(
            Kind::ScimGroup,
            format!("{SCIM_GROUPS}{id}"),
            &record,
            self.config.scim.max_groups,
        )
        .await?;
        scim_json(201, &group_to_scim(&record))
    }

    async fn scim_replace_group(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let key = format!("{SCIM_GROUPS}{id}");
        let (_, raw) = self
            .json::<ScimGroupRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        let input: ScimGroupInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM Group JSON"))?;
        validate_scim_text(&input.display_name, 128)?;
        if input.members.len() > 256 {
            return Err(Error::InvalidArgument("too many group members"));
        }
        let record = ScimGroupRecord {
            id: id.to_owned(),
            external_id: input.external_id,
            display_name: input.display_name,
            members: input.members,
            updated_at: crate::now()?,
        };
        self.apply(vec![StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&record)?),
        }])
        .await?;
        scim_json(200, &group_to_scim(&record))
    }

    async fn scim_patch_group(&self, id: &str, body_bytes: &[u8]) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let key = format!("{SCIM_GROUPS}{id}");
        let (mut record, raw) = self
            .json::<ScimGroupRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        let patch: ScimPatchRequest = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM PatchOp JSON"))?;
        if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == SCIM_SCHEMA_PATCH) {
            return Err(Error::InvalidArgument("invalid SCIM PatchOp schema"));
        }
        for op in patch.operations {
            let kind = op.op.to_ascii_lowercase();
            let path = op.path.as_deref().unwrap_or("");
            if path == "displayName" && matches!(kind.as_str(), "replace" | "add") {
                let s = op
                    .value
                    .as_str()
                    .ok_or(Error::InvalidArgument("invalid displayName"))?;
                validate_scim_text(s, 128)?;
                record.display_name = s.to_owned();
                continue;
            }
            if path == "members" || path.is_empty() {
                let members_val = if path == "members" {
                    &op.value
                } else if let Some(m) = op.value.get("members") {
                    m
                } else if kind == "remove" && path.starts_with("members[value eq ") {
                    &op.value
                } else {
                    return Err(Error::InvalidArgument("unsupported SCIM group patch"));
                };
                match kind.as_str() {
                    "replace" => {
                        let parsed: Vec<ScimGroupMember> =
                            serde_json::from_value(members_val.clone())
                                .map_err(|_| Error::InvalidArgument("invalid SCIM members"))?;
                        if parsed.len() > 256 {
                            return Err(Error::InvalidArgument("too many group members"));
                        }
                        record.members = parsed;
                    }
                    "add" => {
                        let parsed: Vec<ScimGroupMember> =
                            serde_json::from_value(members_val.clone())
                                .map_err(|_| Error::InvalidArgument("invalid SCIM members"))?;
                        for m in parsed {
                            if !record.members.iter().any(|e| e.value == m.value)
                                && record.members.len() < 256
                            {
                                record.members.push(m);
                            }
                        }
                    }
                    "remove" => {
                        if let Some(arr) = members_val.as_array() {
                            let ids: Vec<_> = arr
                                .iter()
                                .filter_map(|v| v.get("value").and_then(|x| x.as_str()))
                                .collect();
                            record.members.retain(|m| !ids.contains(&m.value.as_str()));
                        } else {
                            record.members.clear();
                        }
                    }
                    _ => return Err(Error::InvalidArgument("unsupported SCIM group op")),
                }
                continue;
            }
            if kind == "remove"
                && let Some(inner) = path
                    .strip_prefix("members[value eq \"")
                    .and_then(|s| s.strip_suffix("\"]"))
            {
                record.members.retain(|m| m.value != inner);
                continue;
            }
            return Err(Error::InvalidArgument("unsupported SCIM group patch path"));
        }
        record.updated_at = crate::now()?;
        self.apply(vec![StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&record)?),
        }])
        .await?;
        scim_json(200, &group_to_scim(&record))
    }

    async fn scim_delete_group(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let key = format!("{SCIM_GROUPS}{id}");
        let (_, raw) = self
            .json::<ScimGroupRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        self.delete_counted(Kind::ScimGroup, &key, &raw).await?;
        Ok(scim_empty(204))
    }
}

fn input_to_user_record(
    id: String,
    input: ScimUserInput,
    updated_at: u64,
) -> Result<ScimUserRecord> {
    let email = input
        .emails
        .iter()
        .find(|e| e.primary)
        .or_else(|| input.emails.first())
        .map(|e| e.value.clone());
    if let Some(em) = &email {
        validate_scim_text(em, 256)?;
    }
    if let Some(dn) = &input.display_name {
        validate_scim_text(dn, 256)?;
    }
    let groups = input
        .groups
        .into_iter()
        .filter_map(|g| g.display.or(Some(g.value)))
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .take(64)
        .collect();
    let roles = input
        .roles
        .into_iter()
        .map(|r| r.value)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .take(64)
        .collect();
    Ok(ScimUserRecord {
        id,
        external_id: input.external_id,
        user_name: input.user_name,
        display_name: input.display_name,
        email,
        active: input.active,
        groups,
        roles,
        updated_at,
    })
}

fn user_to_scim(user: &ScimUserRecord, groups: &[ScimGroupRecord]) -> serde_json::Value {
    let mut member_of: Vec<_> = user
        .groups
        .iter()
        .map(|g| serde_json::json!({"display": g, "value": g}))
        .collect();
    for g in groups {
        if g.members
            .iter()
            .any(|m| m.value == user.id || m.value == user.user_name)
            && !user.groups.contains(&g.display_name)
        {
            member_of.push(serde_json::json!({"value": g.id, "display": g.display_name}));
        }
    }
    serde_json::json!({
        "schemas": [SCIM_SCHEMA_USER],
        "id": user.id,
        "externalId": user.external_id,
        "userName": user.user_name,
        "displayName": user.display_name,
        "active": user.active,
        "emails": user.email.as_ref().map(|e| vec![serde_json::json!({"value": e, "primary": true})]).unwrap_or_default(),
        "roles": user.roles.iter().map(|r| serde_json::json!({"value": r})).collect::<Vec<_>>(),
        "groups": member_of,
        "meta": { "resourceType": "User" }
    })
}

fn group_to_scim(group: &ScimGroupRecord) -> serde_json::Value {
    serde_json::json!({
        "schemas": [SCIM_SCHEMA_GROUP],
        "id": group.id,
        "externalId": group.external_id,
        "displayName": group.display_name,
        "members": group.members,
        "meta": { "resourceType": "Group" }
    })
}

fn parse_scim_eq_filter(filter: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = filter.split_once(" eq ")?;
    let val = rhs.trim().strip_prefix('"')?.strip_suffix('"')?;
    Some((lhs.trim(), val))
}

fn validate_scim_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::InvalidArgument("invalid SCIM resource id"));
    }
    Ok(())
}

fn validate_scim_text(value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid SCIM string field"));
    }
    Ok(())
}

fn scim_empty(status: u16) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn scim_json(status: u16, value: &impl Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_string(value).map_err(|e| Error::Backend(Box::new(e)))?;
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/scim+json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::copy_from_slice(encoded.as_bytes())))
        .unwrap())
}

fn scim_error(status: u16, scim_type: &str, detail: &str) -> Result<Response<Full<Bytes>>> {
    scim_json(
        status,
        &serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "scimType": scim_type,
            "detail": detail,
            "status": status.to_string(),
        }),
    )
}
