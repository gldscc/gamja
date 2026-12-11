#[cfg(any(feature = "scim-admin", test))]
use super::types::ScimGroupRecord;
use super::{
    http::validate_scim_id,
    types::{ScimEnrichment, ScimTokenIssued, ScimTokenRecord, ScimUserRecord},
};
use crate::{Authority, identity::Identity};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result};
use std::sync::Arc;

pub(crate) fn matches_scim_user(user: &ScimUserRecord, identity: &Identity) -> bool {
    !identity.is_local_idp_client()
        && (user.external_id.as_deref() == Some(identity.subject.as_str())
            || user.user_name == identity.subject
            || (identity.email.is_some() && user.email == identity.email))
}

impl Authority {
    #[cfg(any(feature = "scim-admin", test))]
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
        let candidate = URL_SAFE_NO_PAD.encode(self.signature("scim-token", token.as_bytes()));
        let dir = self.scim_directory().await?;
        if dir.verify_token_hash(&candidate) {
            return Ok(());
        }
        Err(Error::Unauthorized)
    }

    pub(super) async fn load_active_scim_token_hashes(&self) -> Result<Vec<String>> {
        let store = Arc::clone(&self.idp_directory);
        let tokens = tokio::task::spawn_blocking(move || store.list_tokens(64))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        Ok(tokens
            .into_iter()
            .filter(|t| !t.revoked)
            .map(|t| t.hash)
            .collect())
    }

    pub(crate) async fn load_all_scim_users(&self) -> Result<Vec<ScimUserRecord>> {
        let store = Arc::clone(&self.idp_directory);
        tokio::task::spawn_blocking(move || store.list_users(4096))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))?
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) async fn load_all_scim_groups(&self) -> Result<Vec<ScimGroupRecord>> {
        let store = Arc::clone(&self.idp_directory);
        tokio::task::spawn_blocking(move || store.list_groups(512))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))?
    }

    pub(crate) async fn scim_enrichment(
        &self,
        identity: &Identity,
    ) -> Result<Option<ScimEnrichment>> {
        if identity.is_local_idp_client() {
            return Ok(None);
        }
        if identity.tenant.is_some() {
            return self.scim_enrichment_live(identity).await;
        }
        let dir = self.scim_directory().await?;
        Ok(dir.enrichment(identity))
    }

    /// Strongly consistent (`consistent_read: true`) authoritative directory status lookup
    /// bypassing `ScimDirectoryCache` (`VerificationFreshness::LiveControlPlane`).
    ///
    /// - Tenant-scoped identities (`identity.tenant.is_some()`): direct base-table `GetItem` on
    ///   `USER#{tenant}#{subject}`, failing closed if suspended or missing.
    /// - SCIM / external identities (`identity.tenant.is_none()`): strongly consistent base-table
    ///   lookups on `USER#root#{subject}` and `SCIM_LOOKUP#*` index rows followed by `GetItem`
    ///   on the authoritative user row. Fails closed on any storage/RPC error.
    pub(crate) async fn scim_enrichment_live(
        &self,
        identity: &Identity,
    ) -> Result<Option<ScimEnrichment>> {
        if identity.is_local_idp_client() {
            return Ok(None);
        }
        let store = Arc::clone(&self.idp_directory);
        let identity_owned = identity.clone();
        tokio::task::spawn_blocking(move || store.lookup_user_live(&identity_owned))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))?
    }

    pub async fn issue_scim_token(
        &self,
        cookie: &str,
        csrf: &str,
        name: &str,
    ) -> Result<ScimTokenIssued> {
        let _permit = self.enter()?;
        self.authorize_privileged_action(cookie, Some(csrf), "cluster:ExternalAuthPut", "*")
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
        let store = Arc::clone(&self.idp_directory);
        tokio::task::spawn_blocking(move || store.create_token(&record, max_tokens))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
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
        self.authorize_privileged_action(cookie, Some(csrf), "cluster:ExternalAuthPut", "*")
            .await?;
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        tokio::task::spawn_blocking(move || {
            let (mut record, rev) = store.get_token(&id_owned)?.ok_or(Error::NotFound)?;
            record.revoked = true;
            store.update_token(&record, rev.as_deref())
        })
        .await
        .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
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
        self.authorize_privileged_action(cookie, Some(csrf), "cluster:ExternalAuthPut", "*")
            .await?;
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let updated_at = crate::now()?;
        let store = Arc::clone(&self.idp_directory);
        tokio::task::spawn_blocking(move || {
            let (mut record, rev) = store.get_user(&id_owned)?.ok_or(Error::NotFound)?;
            record.active = active;
            record.updated_at = updated_at;
            store.update_user(&record, &rev)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        Ok(())
    }
}
