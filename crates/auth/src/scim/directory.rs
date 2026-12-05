use super::{
    SCIM_GROUPS, SCIM_TOKENS, SCIM_USERS,
    http::validate_scim_id,
    types::{
        DirectorySnapshot, ScimEnrichment, ScimGroupRecord, ScimTokenIssued, ScimTokenRecord,
        ScimTokenSummary, ScimUserRecord, ScimUserSummary,
    },
};
use crate::{
    Authority,
    identity::Identity,
    records::{self, Kind},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{StateCondition, StateMutation};
use model::{ChunkId, Error, Result};

pub(crate) fn matches_scim_user(user: &ScimUserRecord, identity: &Identity) -> bool {
    user.external_id.as_deref() == Some(identity.subject.as_str())
        || user.user_name == identity.subject
        || (identity.email.is_some() && user.email == identity.email)
}

fn collect_effective_groups(user: &ScimUserRecord, all_groups: &[ScimGroupRecord]) -> Vec<String> {
    let mut groups = user.groups.clone();
    for grp in all_groups {
        if grp
            .members
            .iter()
            .any(|m| m.value == user.id || m.value == user.user_name)
            && !groups.contains(&grp.display_name)
        {
            groups.push(grp.display_name.clone());
        }
    }
    groups
}

impl Authority {
    pub(crate) async fn verify_scim_bearer(&self, auth_header: Option<&str>) -> Result<()> {
        let scim = self.with_external_auth(|ext| ext.scim.clone());
        if !scim.enabled {
            return Err(Error::NotFound);
        }
        let header = auth_header.ok_or(Error::Unauthorized)?;
        let (scheme, token) = header.split_once(' ').ok_or(Error::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("bearer") || token.len() < 16 || token.len() > 256 {
            return Err(Error::Unauthorized);
        }
        if let Some(static_tok) = &scim.static_bearer_token {
            let a = self.signature("scim-static", token.as_bytes());
            let b = self.signature("scim-static", static_tok.as_bytes());
            if model::crypto::ct_eq(&a, &b) {
                return Ok(());
            }
        }
        let page = self.list(SCIM_TOKENS, None, 64).await?;
        let candidate = URL_SAFE_NO_PAD.encode(self.signature("scim-token", token.as_bytes()));
        for key in page.keys {
            if let Some((record, _)) = self.json::<ScimTokenRecord>(key).await?
                && !record.revoked
                && model::crypto::ct_eq(record.hash.as_bytes(), candidate.as_bytes())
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
        let matched = users.into_iter().find(|u| matches_scim_user(u, identity));
        let Some(user) = matched else {
            return Ok(None);
        };
        let all_groups = self.load_all_scim_groups().await?;
        let groups = collect_effective_groups(&user, &all_groups);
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
        let groups = collect_effective_groups(&user, &all_groups);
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
                let effective_groups = collect_effective_groups(&u, &groups);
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
            scim_enabled: self.with_external_auth(|ext| ext.scim.enabled),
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
            return Err(Error::InvalidArgument("invalid SCIM token name".into()));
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
        let max_tokens = self.with_external_auth(|ext| ext.scim.max_tokens);
        self.create_counted(
            Kind::ScimToken,
            format!("{SCIM_TOKENS}{id}"),
            &record,
            max_tokens,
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
        .await?;
        self.bump_revocation_epoch_async().await?;
        Ok(())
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
        .await?;
        self.bump_revocation_epoch_async().await?;
        Ok(())
    }
}
