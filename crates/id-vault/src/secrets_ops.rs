//! Secondary Secrets Manager operations: describe/list/versions/tags/random password.

use crate::{
    audit::AuditInput,
    authz_bridge::VerifiedCaller,
    secrets::{
        SK_META, SK_VER_PREFIX, SecretMeta, SecretRequestOpts, SecretVersionRecord, SecretsManager,
        meta_to_json, normalize_branch, parse_string_list, parse_tags_array, req_str, secret_pk,
    },
    tables::decode_payload,
};
use contracts::{
    authz::MAX_PRINCIPAL_TAGS, iam_actions::secretsmanager as sm_act, table::AttributeValue,
};
use model::{Error, Result, time::now_ms};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

impl SecretsManager {
    pub fn vault_kv_get(
        &self,
        path: &str,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let resp =
            self.handle_target("GetSecretValue", &json!({ "SecretId": path }), caller, opts)?;
        let raw_str = resp
            .get("SecretString")
            .and_then(Value::as_str)
            .ok_or(Error::NotFound)?;
        let data: Value =
            serde_json::from_str(raw_str).unwrap_or_else(|_| json!({ "value": raw_str }));
        Ok(json!({
            "request_id": resp.get("VersionId").cloned().unwrap_or(Value::Null),
            "data": {
                "data": data,
                "metadata": {
                    "version": 1,
                    "created_time": resp.get("CreatedDate").cloned().unwrap_or(Value::Null),
                }
            }
        }))
    }

    pub fn vault_kv_put(
        &self,
        path: &str,
        body: &Value,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let data = body.get("data").unwrap_or(body);
        let secret_string = serde_json::to_string(data).map_err(Error::backend)?;
        let branch = normalize_branch(opts.branch.as_deref())?;
        let exists = self
            .load_meta(caller.principal.namespace(), &branch, path)?
            .is_some();
        let req = json!({ "Name": path, "SecretId": path, "SecretString": secret_string });
        let out = if exists {
            self.put_secret_value(&req, caller, &branch)?
        } else {
            self.create_secret(&req, caller, &branch)?
        };
        Ok(json!({
            "data": {
                "version": out.get("VersionId").cloned().unwrap_or(Value::Null),
                "destroyed": false,
            }
        }))
    }

    pub fn vault_kv_delete(
        &self,
        path: &str,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let branch = normalize_branch(opts.branch.as_deref())?;
        self.delete_secret(
            &json!({ "SecretId": path, "ForceDeleteWithoutRecovery": true }),
            caller,
            &branch,
        )
    }

    pub(crate) fn describe_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::DESCRIBE_SECRET, &meta.arn, &meta.tags)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::DESCRIBE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(meta_to_json(&meta))
    }

    pub(crate) fn list_secrets(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        self.authz
            .authorize_caller(caller, sm_act::LIST_SECRETS, "*", &BTreeMap::new())?;
        let tenant = caller.principal.namespace();
        let include_planned = body
            .get("IncludePlannedDeletion")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let gsi_pk = format!("SECRET#{tenant}");
        let sk_prefix = format!("{branch}#");
        let items = self
            .store
            .query_tenant_group(&gsi_pk, Some(&sk_prefix), 1024)?;
        let mut out = Vec::new();
        for item in items {
            if item.get("sk") != Some(&AttributeValue::S(SK_META.to_owned())) {
                continue;
            }
            let meta: SecretMeta = decode_payload(&item)?;
            if meta.tenant != tenant || meta.branch != branch {
                continue;
            }
            if !include_planned && meta.deleted_at_ms.is_some() {
                continue;
            }
            out.push(meta_to_json(&meta));
        }
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: sm_act::LIST_SECRETS,
            target: "*",
            outcome: "ok",
        })?;
        Ok(json!({ "SecretList": out }))
    }

    pub(crate) fn list_version_ids(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz.authorize_caller(
            caller,
            sm_act::LIST_SECRET_VERSION_IDS,
            &meta.arn,
            &meta.tags,
        )?;
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let items = self.store.query_pk(
            self.store.ids.vault_secrets,
            &pk,
            Some(SK_VER_PREFIX),
            true,
            1024,
        )?;
        let mut versions = Vec::new();
        for item in items {
            let ver: SecretVersionRecord = decode_payload(&item)?;
            let stages: Vec<String> = meta
                .version_stages
                .iter()
                .filter_map(|(st, vid)| (vid == &ver.version_id).then_some(st.clone()))
                .collect();
            versions.push(json!({
                "VersionId": ver.version_id,
                "VersionStages": stages,
                "CreatedDate": (ver.created_at_ms as f64) / 1000.0,
            }));
        }
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::LIST_SECRET_VERSION_IDS,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": meta.arn, "Name": meta.name, "Versions": versions }))
    }

    pub(crate) fn update_version_stage(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let stage = req_str(body, "VersionStage")?;
        let mut meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz.authorize_caller(
            caller,
            sm_act::UPDATE_SECRET_VERSION_STAGE,
            &meta.arn,
            &meta.tags,
        )?;
        if let Some(move_to) = body.get("MoveToVersionId").and_then(Value::as_str) {
            if let Some(old_cur) = meta.version_stages.get(stage).cloned()
                && stage == "AWSCURRENT"
                && old_cur != move_to
            {
                meta.version_stages
                    .insert("AWSPREVIOUS".to_owned(), old_cur);
            }
            meta.version_stages
                .insert(stage.to_owned(), move_to.to_owned());
        } else if let Some(remove_from) = body.get("RemoveFromVersionId").and_then(Value::as_str)
            && meta.version_stages.get(stage).map(String::as_str) == Some(remove_from)
        {
            meta.version_stages.remove(stage);
        }
        meta.last_changed_ms = now_ms();
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::UPDATE_SECRET_VERSION_STAGE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": meta.arn, "Name": meta.name }))
    }

    pub(crate) fn tag_resource(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let mut meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        let new_tags = parse_tags_array(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, sm_act::TAG_RESOURCE, &meta.arn, &new_tags)?;
        for (k, v) in new_tags {
            meta.tags.insert(k, v);
        }
        if meta.tags.len() > MAX_PRINCIPAL_TAGS {
            return Err(Error::InvalidArgument("too many secret tags".into()));
        }
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::TAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn untag_resource(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let mut meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::UNTAG_RESOURCE, &meta.arn, &meta.tags)?;
        for key in parse_string_list(body.get("TagKeys")).unwrap_or_default() {
            meta.tags.remove(&key);
        }
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::UNTAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn get_random_password(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
    ) -> Result<Value> {
        self.authz
            .authorize_caller(caller, sm_act::GET_RANDOM_PASSWORD, "*", &BTreeMap::new())?;
        let len = body
            .get("PasswordLength")
            .and_then(Value::as_u64)
            .unwrap_or(32)
            .clamp(4, 512) as usize;
        let exclude_punct = body
            .get("ExcludePunctuation")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let charset: &[u8] = if exclude_punct {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        } else {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+"
        };
        let mut rnd = Zeroizing::new(vec![0u8; len]);
        getrandom::fill(rnd.as_mut_slice())
            .map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let pw: String = rnd
            .iter()
            .map(|b| charset[(*b as usize) % charset.len()] as char)
            .collect();
        self.audit.record(AuditInput {
            tenant: caller.principal.namespace(),
            actor: caller.principal.arn(),
            action: sm_act::GET_RANDOM_PASSWORD,
            target: "*",
            outcome: "ok",
        })?;
        Ok(json!({ "RandomPassword": pw }))
    }
}
