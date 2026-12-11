//! Directory CRUD over `_gamja.idp.directory` (Tenants, Users, Groups, JIT memberships, M2M Clients).

use crate::{
    crypto::{KeyHierarchy, seal_aead},
    idp::{
        crypto_auth::hash_password,
        domain::{canonicalize_email, is_email_allowed},
        types::{
            EmailDomainPolicy, GroupMembership, GroupRecord, OAuthClientRecord, PasskeyCredential,
            TenantRecord, UserRecord, UserStatus, validate_principal_tags,
        },
    },
    tables::{VaultStore, decode_payload, encode_json_item, set_ttl},
};
use auth::Authority;
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::table::{
    AttributeValue, ConditionExpr, MAX_PLATFORM_ITEM_BYTES, PutItemReq, ReturnValues,
    TransactWriteAction, TransactWriteReq,
};
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const PK_TENANT_PREFIX: &str = "TENANT#";
const PK_USER_PREFIX: &str = "USER#";
const PK_GROUP_PREFIX: &str = "GROUP#";
const PK_MEMBER_PREFIX: &str = "MEMBER#";
const PK_CLIENT_PREFIX: &str = "CLIENT#";
const SK_META: &str = "META";
use crate::tables::SYSTEM_TENANT;

#[derive(Clone, Debug, Deserialize)]
pub struct CreateUserReq {
    pub tenant: String,
    pub user_id: String,
    pub email: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub principal_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub transitive_tag_keys: Vec<String>,
    #[serde(default)]
    pub email_verified: bool,
}

#[derive(Clone)]
pub struct DirectoryService {
    pub store: VaultStore,
    pub keys: Arc<KeyHierarchy>,
    pub authority: Arc<Authority>,
    pub issuer: String,
    lookup_index_ready: Arc<AtomicBool>,
}

impl DirectoryService {
    pub fn new(
        store: VaultStore,
        keys: Arc<KeyHierarchy>,
        authority: Arc<Authority>,
        issuer: String,
    ) -> Self {
        Self {
            store,
            keys,
            authority,
            issuer: issuer.trim_end_matches('/').to_owned(),
            lookup_index_ready: Arc::new(AtomicBool::new(false)),
        }
    }

    fn ensure_lookup_index_ready(&self) -> Result<()> {
        if !self.lookup_index_ready.load(Ordering::Acquire) {
            auth::scim::ensure_scim_lookup_index_ready(
                self.store.table.as_ref(),
                self.store.ids.idp_directory,
            )?;
            self.lookup_index_ready.store(true, Ordering::Release);
        }
        Ok(())
    }

    pub fn upsert_tenant(
        &self,
        tenant: &str,
        mut policy: EmailDomainPolicy,
    ) -> Result<TenantRecord> {
        policy.canonicalize_and_validate()?;
        let rec = TenantRecord {
            tenant: tenant.to_owned(),
            display_name: None,
            email_policy: policy,
            created_at_ms: now_ms(),
        };
        let pk = format!("{PK_TENANT_PREFIX}{tenant}");
        self.store
            .put_json(self.store.ids.idp_directory, &pk, SK_META, &rec, |_| {})?;
        Ok(rec)
    }

    pub fn get_or_default_tenant(&self, tenant: &str) -> Result<TenantRecord> {
        let pk = format!("{PK_TENANT_PREFIX}{tenant}");
        if let Some(rec) =
            self.store
                .get_json::<TenantRecord>(self.store.ids.idp_directory, &pk, SK_META)?
        {
            return Ok(rec);
        }
        Ok(TenantRecord {
            tenant: tenant.to_owned(),
            display_name: None,
            email_policy: EmailDomainPolicy::default(),
            created_at_ms: 0,
        })
    }

    pub fn create_user(&self, req: &CreateUserReq) -> Result<UserRecord> {
        let password_hash = req.password.as_deref().map(hash_password).transpose()?;
        self.create_user_with_hash(req, password_hash)
    }

    pub fn create_user_with_hash(
        &self,
        req: &CreateUserReq,
        password_hash: Option<String>,
    ) -> Result<UserRecord> {
        let (email, _) = canonicalize_email(&req.email)?;
        validate_principal_tags(&req.principal_tags)?;
        let tenant = self.get_or_default_tenant(&req.tenant)?;
        if !is_email_allowed(&email, &tenant.email_policy.allowed_email_domains)? {
            return Err(Error::Unauthorized);
        }
        let now = now_ms();
        let user = UserRecord {
            tenant: req.tenant.clone(),
            user_id: req.user_id.clone(),
            email,
            email_verified: req.email_verified,
            email_verified_at_ms: req.email_verified.then_some(now),
            pending_email: None,
            password_hash,
            totp_sealed_b64: None,
            passkeys: Vec::new(),
            principal_tags: req.principal_tags.clone(),
            transitive_tag_keys: req.transitive_tag_keys.clone(),
            status: UserStatus::Active,
            created_at_ms: now,
            updated_at_ms: now,
            external_id: None,
            user_name: None,
            display_name: None,
            scim_groups: Vec::new(),
            scim_roles: Vec::new(),
            revocation_gen: 0,
        };
        self.put_user_if_absent(&user)?;
        Ok(user)
    }

    fn put_user_transact(
        &self,
        user: &UserRecord,
        prev: Option<&UserRecord>,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        validate_principal_tags(&user.principal_tags)?;
        self.ensure_lookup_index_ready()?;
        let tid = self.store.ids.idp_directory;
        let pk = format!("{PK_USER_PREFIX}{}#{}", user.tenant, user.user_id);
        let entity_sk = format!("{}#{}", user.tenant, user.user_id);
        let gsi_email = (!user.email.is_empty()).then(|| format!("{}#{}", user.tenant, user.email));
        let item = encode_json_item(&pk, SK_META, user, |item| {
            item.insert("entity_kind".to_owned(), AttributeValue::S("USER".into()));
            item.insert("entity_sk".to_owned(), AttributeValue::S(entity_sk));
            if let Some(email_pk) = gsi_email {
                item.insert("gsi_email_pk".to_owned(), AttributeValue::S(email_pk));
            }
            item.insert(
                "updated_at_ms".to_owned(),
                AttributeValue::N(user.updated_at_ms.to_string()),
            );
        })?;
        let check_req = PutItemReq {
            table_id: tid,
            item: item.clone(),
            condition: condition.clone(),
            return_values: ReturnValues::None,
        };
        check_req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;

        let old_pks = prev
            .map(|p| {
                auth::scim::scim_lookup_pks_for(
                    &p.tenant,
                    &p.user_id,
                    p.external_id.as_deref(),
                    p.user_name.as_deref(),
                    &p.email,
                )
            })
            .unwrap_or_default();
        let new_pks = auth::scim::scim_lookup_pks_for(
            &user.tenant,
            &user.user_id,
            user.external_id.as_deref(),
            user.user_name.as_deref(),
            &user.email,
        );
        let mut actions = Vec::with_capacity(1 + new_pks.len() + old_pks.len());
        actions.push(TransactWriteAction::Put {
            table_id: tid,
            item,
            condition,
        });
        auth::scim::append_scim_lookup_actions(
            tid,
            &user.user_id,
            &new_pks,
            &old_pks,
            &mut actions,
        );
        self.store.table.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    pub fn put_user_if_absent(&self, user: &UserRecord) -> Result<()> {
        let cond = ConditionExpr {
            expression: "attribute_not_exists(pk)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        self.put_user_transact(user, None, Some(cond))
    }

    pub fn put_user(&self, user: &UserRecord) -> Result<()> {
        let prev = self.get_user(&user.tenant, &user.user_id)?;
        self.put_user_transact(user, prev.as_ref(), None)
    }

    pub fn get_user(&self, tenant: &str, user_id: &str) -> Result<Option<UserRecord>> {
        let pk = format!("{PK_USER_PREFIX}{tenant}#{user_id}");
        self.store
            .get_json(self.store.ids.idp_directory, &pk, SK_META)
    }

    pub fn find_user_by_email(&self, tenant: &str, email: &str) -> Result<Option<UserRecord>> {
        let (canon, _) = canonicalize_email(email)?;
        let items = self.store.query_gsi(
            self.store.ids.idp_directory,
            "gsi_email",
            "gsi_email_pk",
            &format!("{tenant}#{canon}"),
            1,
        )?;
        items.first().map(decode_payload).transpose()
    }

    pub fn set_user_totp_secret(&self, tenant: &str, user_id: &str, secret: &[u8]) -> Result<()> {
        let dek = self.keys.tenant_dek(SYSTEM_TENANT)?;
        let aad = format!("user-totp\0{tenant}\0{user_id}");
        let sealed = STANDARD.encode(seal_aead(&dek, aad.as_bytes(), secret, 1)?);
        self.update_user_cas(tenant, user_id, |user| {
            user.totp_sealed_b64 = Some(sealed.clone());
            Ok(())
        })?;
        Ok(())
    }

    pub fn add_user_passkey(
        &self,
        tenant: &str,
        user_id: &str,
        cred: PasskeyCredential,
    ) -> Result<()> {
        self.update_user_cas(tenant, user_id, |user| {
            user.passkeys
                .retain(|p| p.credential_id_b64 != cred.credential_id_b64);
            user.passkeys.push(cred.clone());
            Ok(())
        })?;
        Ok(())
    }

    /// Atomically read-modify-write a `UserRecord` using optimistic CAS on `updated_at_ms`
    /// (with legacy fallback on `attribute_not_exists(updated_at_ms) AND payload = :prev_payload`).
    pub fn update_user_cas<F>(&self, tenant: &str, user_id: &str, mut f: F) -> Result<UserRecord>
    where
        F: FnMut(&mut UserRecord) -> Result<()>,
    {
        let pk = format!("{PK_USER_PREFIX}{tenant}#{user_id}");
        for _ in 0..8 {
            let (mut user, raw_prev): (UserRecord, String) = self
                .store
                .get_json_with_raw(self.store.ids.idp_directory, &pk, SK_META)?
                .ok_or(Error::NotFound)?;
            let prev_snapshot = user.clone();
            let prev_updated = user.updated_at_ms;
            f(&mut user)?;
            user.updated_at_ms = now_ms().max(prev_updated.saturating_add(1));
            match self.put_user_cas(&user, &prev_snapshot, prev_updated, &raw_prev) {
                Ok(()) => return Ok(user),
                Err(Error::Conflict(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict("concurrent user update conflict".into()))
    }

    fn put_user_cas(
        &self,
        user: &UserRecord,
        prev: &UserRecord,
        prev_updated: u64,
        prev_payload: &str,
    ) -> Result<()> {
        let mut expr_attr_values = BTreeMap::new();
        expr_attr_values.insert(
            ":prev".to_owned(),
            AttributeValue::N(prev_updated.to_string()),
        );
        expr_attr_values.insert(
            ":prev_payload".to_owned(),
            AttributeValue::S(prev_payload.to_owned()),
        );
        let cond = ConditionExpr {
            expression: "attribute_exists(pk) AND (updated_at_ms = :prev OR (attribute_not_exists(updated_at_ms) AND payload = :prev_payload))".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values,
        };
        self.put_user_transact(user, Some(prev), Some(cond))
    }

    /// Conditionally advance a passkey's signature counter using optimistic concurrency
    /// on `updated_at_ms` (and legacy payload fallback) so concurrent assertion replays
    /// cannot regress `sign_count`.
    pub fn advance_passkey_sign_count(
        &self,
        tenant: &str,
        user_id: &str,
        cred_id: &str,
        expected_prev: u32,
        new_sign_count: u32,
    ) -> Result<()> {
        self.update_user_cas(tenant, user_id, |user| {
            let pk_cred = user
                .passkeys
                .iter_mut()
                .find(|p| p.credential_id_b64 == cred_id)
                .ok_or(Error::Unauthorized)?;
            if pk_cred.sign_count != expected_prev || new_sign_count <= pk_cred.sign_count {
                return Err(Error::Unauthorized);
            }
            pk_cred.sign_count = new_sign_count;
            Ok(())
        })
        .map(|_| ())
        .map_err(|e| match e {
            Error::Conflict(_) => Error::Unauthorized,
            other => other,
        })
    }

    pub fn set_user_status(
        &self,
        tenant: &str,
        user_id: &str,
        status: UserStatus,
    ) -> Result<UserRecord> {
        let updated = self.update_user_cas(tenant, user_id, |user| {
            user.status = status;
            if status == UserStatus::Suspended {
                user.revocation_gen = user.revocation_gen.saturating_add(1);
            }
            Ok(())
        })?;
        if status == UserStatus::Suspended || updated.revocation_gen > 0 {
            self.authority.revoke_stale_sts_sessions_for_user(
                &self.issuer,
                tenant,
                user_id,
                updated.revocation_gen,
            )?;
        }
        Ok(updated)
    }

    pub fn create_group(
        &self,
        tenant: &str,
        group_name: &str,
        principal_tags: BTreeMap<String, String>,
    ) -> Result<GroupRecord> {
        validate_principal_tags(&principal_tags)?;
        let now = now_ms();
        let rec = GroupRecord {
            tenant: tenant.to_owned(),
            group_name: group_name.to_owned(),
            principal_tags,
            created_at_ms: now,
            group_id: None,
            external_id: None,
            updated_at_ms: now,
        };
        let pk = format!("{PK_GROUP_PREFIX}{tenant}#{group_name}");
        let entity_sk = format!("{tenant}#{group_name}");
        self.store
            .put_json(self.store.ids.idp_directory, &pk, SK_META, &rec, |item| {
                item.insert("entity_kind".to_owned(), AttributeValue::S("GROUP".into()));
                item.insert("entity_sk".to_owned(), AttributeValue::S(entity_sk));
                item.insert(
                    "gsi_tenant_group_pk".to_owned(),
                    AttributeValue::S(format!("{tenant}#{group_name}")),
                );
            })?;
        Ok(rec)
    }

    pub fn add_group_membership(
        &self,
        tenant: &str,
        user_id: &str,
        group_name: &str,
        ttl_secs: Option<u64>,
    ) -> Result<GroupMembership> {
        let expires_at_sec = ttl_secs.map(|d| now_secs().saturating_add(d));
        let mem = GroupMembership {
            tenant: tenant.to_owned(),
            user_id: user_id.to_owned(),
            group_name: group_name.to_owned(),
            expires_at_sec,
            granted_at_ms: now_ms(),
        };
        let pk = format!("{PK_MEMBER_PREFIX}{tenant}#{user_id}");
        self.store.put_json(
            self.store.ids.idp_directory,
            &pk,
            group_name,
            &mem,
            |item| {
                set_ttl(item, expires_at_sec);
                item.insert(
                    "gsi_tenant_group_pk".to_owned(),
                    AttributeValue::S(format!("{tenant}#{group_name}")),
                );
            },
        )?;
        Ok(mem)
    }

    /// Resolve active (non-expired JIT) group memberships and merged group PrincipalTags for a user.
    pub fn effective_groups_and_tags(
        &self,
        tenant: &str,
        user_id: &str,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
        let pk = format!("{PK_MEMBER_PREFIX}{tenant}#{user_id}");
        let items = self
            .store
            .query_pk(self.store.ids.idp_directory, &pk, None, true, 256)?;
        let now = now_secs();
        let mut groups = Vec::new();
        let mut tags = BTreeMap::new();
        for item in items {
            let mem: GroupMembership = decode_payload(&item)?;
            if mem.expires_at_sec.is_some_and(|exp| exp <= now) {
                continue;
            }
            let gpk = format!("{PK_GROUP_PREFIX}{tenant}#{}", mem.group_name);
            if let Some(grp) =
                self.store
                    .get_json::<GroupRecord>(self.store.ids.idp_directory, &gpk, SK_META)?
            {
                for (k, v) in grp.principal_tags {
                    tags.insert(k, v);
                }
            }
            groups.push(mem.group_name);
        }
        Ok((groups, tags))
    }

    pub fn upsert_client(
        &self,
        client: OAuthClientRecord,
        raw_secret: Option<&str>,
    ) -> Result<OAuthClientRecord> {
        let hash = raw_secret.map(hash_password).transpose()?;
        self.upsert_client_with_hash(client, hash)
    }

    pub fn upsert_client_with_hash(
        &self,
        mut client: OAuthClientRecord,
        client_secret_hash: Option<String>,
    ) -> Result<OAuthClientRecord> {
        validate_principal_tags(&client.principal_tags)?;
        if let Some(hash) = client_secret_hash {
            client.client_secret_hash = Some(hash);
        }
        let pk = format!("{PK_CLIENT_PREFIX}{}#{}", client.tenant, client.client_id);
        let gsi_cid = format!("{}#{}", client.tenant, client.client_id);
        self.store.put_json(
            self.store.ids.idp_directory,
            &pk,
            SK_META,
            &client,
            |item| {
                item.insert("gsi_client_id_pk".to_owned(), AttributeValue::S(gsi_cid));
            },
        )?;
        Ok(client)
    }

    pub fn get_client(&self, tenant: &str, client_id: &str) -> Result<Option<OAuthClientRecord>> {
        let pk = format!("{PK_CLIENT_PREFIX}{tenant}#{client_id}");
        self.store
            .get_json(self.store.ids.idp_directory, &pk, SK_META)
    }
}
