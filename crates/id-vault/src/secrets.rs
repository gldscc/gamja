//! AWS Secrets Manager (`X-Amz-Target: secretsmanager.<Op>`, `x-amz-json-1.1`)
//! + branch/time-travel (`x-gamja-branch`, `x-gamja-as-of`) + Vault/ESO KV v2 (`/v1/secret/data/*`).

use crate::{
    audit::{AuditInput, AuditLog},
    authz_bridge::{VaultAuthz, VerifiedCaller},
    crypto::{KeyHierarchy, open_aead, seal_aead, secret_aad},
    tables::{VaultStore, decode_payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{iam_actions::secretsmanager as sm_act, table::AttributeValue};
use model::{Error, Result, time::now_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

pub(crate) const SK_META: &str = "META";
pub(crate) const SK_VER_PREFIX: &str = "VER#";
const DEFAULT_BRANCH: &str = "main";
const DEFAULT_RECOVERY_WINDOW_DAYS: u64 = 30;
const MS_PER_DAY: u64 = 86_400_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretMeta {
    pub tenant: String,
    pub branch: String,
    pub name: String,
    pub arn: String,
    pub description: Option<String>,
    pub kms_key_id: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub created_at_ms: u64,
    pub last_changed_ms: u64,
    pub deleted_at_ms: Option<u64>,
    pub scheduled_deletion_ms: Option<u64>,
    pub next_ver_num: u64,
    pub version_stages: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SecretVersionRecord {
    pub version_id: String,
    pub version_num: u64,
    pub created_at_ms: u64,
    pub sealed_b64: String,
    pub is_binary: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SecretRequestOpts {
    pub branch: Option<String>,
    pub as_of_ms: Option<u64>,
}

#[derive(Clone)]
pub struct SecretsManager {
    pub store: VaultStore,
    pub keys: Arc<KeyHierarchy>,
    pub authz: Arc<VaultAuthz>,
    pub audit: Arc<AuditLog>,
    pub region: String,
}

impl SecretsManager {
    pub fn new(
        store: VaultStore,
        keys: Arc<KeyHierarchy>,
        authz: Arc<VaultAuthz>,
        audit: Arc<AuditLog>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            store,
            keys,
            authz,
            audit,
            region: region.into(),
        }
    }

    pub fn handle_target(
        &self,
        op: &str,
        body: &Value,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let branch = normalize_branch(opts.branch.as_deref())?;
        match op {
            "CreateSecret" => self.create_secret(body, caller, &branch),
            "PutSecretValue" => self.put_secret_value(body, caller, &branch),
            "GetSecretValue" => self.get_secret_value(body, caller, &branch, opts.as_of_ms),
            "UpdateSecret" => self.update_secret(body, caller, &branch),
            "DeleteSecret" => self.delete_secret(body, caller, &branch),
            "RestoreSecret" => self.restore_secret(body, caller, &branch),
            "DescribeSecret" => self.describe_secret(body, caller, &branch),
            "ListSecrets" => self.list_secrets(body, caller, &branch),
            "ListSecretVersionIds" => self.list_version_ids(body, caller, &branch),
            "UpdateSecretVersionStage" => self.update_version_stage(body, caller, &branch),
            "TagResource" => self.tag_resource(body, caller, &branch),
            "UntagResource" => self.untag_resource(body, caller, &branch),
            "GetRandomPassword" => self.get_random_password(body, caller),
            _ => Err(Error::InvalidArgument(
                format!("unsupported Secrets Manager operation: {op}").into(),
            )),
        }
    }

    pub(crate) fn create_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let name = req_str(body, "Name")?;
        validate_secret_name(name)?;
        let tenant = caller.principal.namespace();
        let arn = self.secret_arn(&caller.account_id, name);
        let tags = parse_tags_array(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, sm_act::CREATE_SECRET, &arn, &tags)?;
        if self.load_meta(tenant, branch, name)?.is_some() {
            return Err(Error::Conflict(
                format!("secret '{name}' already exists").into(),
            ));
        }
        let now = now_ms();
        let mut meta = SecretMeta {
            tenant: tenant.to_owned(),
            branch: branch.to_owned(),
            name: name.to_owned(),
            arn: arn.clone(),
            description: body
                .get("Description")
                .and_then(Value::as_str)
                .map(str::to_owned),
            kms_key_id: body
                .get("KmsKeyId")
                .and_then(Value::as_str)
                .map(str::to_owned),
            tags,
            created_at_ms: now,
            last_changed_ms: now,
            deleted_at_ms: None,
            scheduled_deletion_ms: None,
            next_ver_num: 1,
            version_stages: BTreeMap::new(),
        };
        let ver_id = self.maybe_write_initial_value(&mut meta, body, now)?;
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: sm_act::CREATE_SECRET,
            target: &arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": arn, "Name": name, "VersionId": ver_id }))
    }

    pub(crate) fn put_secret_value(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let mut meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        if meta.deleted_at_ms.is_some() {
            return Err(Error::Conflict("secret is marked for deletion".into()));
        }
        self.authz
            .authorize_caller(caller, sm_act::PUT_SECRET_VALUE, &meta.arn, &meta.tags)?;
        let (plaintext, is_binary) = extract_secret_bytes(body)?;
        let requested_id = body.get("ClientRequestToken").and_then(Value::as_str);
        let stages = parse_string_list(body.get("VersionStages"))
            .unwrap_or_else(|| vec!["AWSCURRENT".to_owned()]);
        let ver_id =
            self.write_secret_version(&mut meta, &plaintext, is_binary, requested_id, &stages)?;
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::PUT_SECRET_VALUE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "ARN": meta.arn,
            "Name": meta.name,
            "VersionId": ver_id,
            "VersionStages": stages,
        }))
    }

    fn get_secret_value(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
        as_of_ms: Option<u64>,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        if meta.deleted_at_ms.is_some() {
            return Err(Error::Conflict("secret is marked for deletion".into()));
        }
        self.authz
            .authorize_caller(caller, sm_act::GET_SECRET_VALUE, &meta.arn, &meta.tags)?;
        let ver = self.select_version(&meta, body, as_of_ms)?;
        let dek = self.keys.tenant_dek(&meta.tenant)?;
        let sealed = STANDARD
            .decode(&ver.sealed_b64)
            .map_err(|_| Error::corruption("corrupt secret base64"))?;
        let aad = secret_aad(&meta.tenant, &meta.name, ver.version_num);
        let plain = open_aead(&dek, &aad, &sealed)?;
        let stages: Vec<String> = meta
            .version_stages
            .iter()
            .filter_map(|(st, vid)| (vid == &ver.version_id).then_some(st.clone()))
            .collect();
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::GET_SECRET_VALUE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        let mut out = json!({
            "ARN": meta.arn,
            "Name": meta.name,
            "VersionId": ver.version_id,
            "VersionStages": stages,
            "CreatedDate": (ver.created_at_ms as f64) / 1000.0,
        });
        if ver.is_binary {
            out["SecretBinary"] = Value::String(STANDARD.encode(plain.as_slice()));
        } else {
            let s = std::str::from_utf8(plain.as_slice())
                .map_err(|_| Error::corruption("non-utf8 secret string"))?;
            out["SecretString"] = Value::String(s.to_owned());
        }
        Ok(out)
    }

    fn update_secret(&self, body: &Value, caller: &VerifiedCaller, branch: &str) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let mut meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::UPDATE_SECRET, &meta.arn, &meta.tags)?;
        if let Some(desc) = body.get("Description").and_then(Value::as_str) {
            meta.description = Some(desc.to_owned());
        }
        if let Some(kid) = body.get("KmsKeyId").and_then(Value::as_str) {
            meta.kms_key_id = Some(kid.to_owned());
        }
        let ver_id = self.maybe_write_initial_value(&mut meta, body, now_ms())?;
        meta.last_changed_ms = now_ms();
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::UPDATE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": meta.arn, "Name": meta.name, "VersionId": ver_id }))
    }

    pub(crate) fn delete_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let mut meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::DELETE_SECRET, &meta.arn, &meta.tags)?;
        let force = body
            .get("ForceDeleteWithoutRecovery")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let now = now_ms();
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        if force {
            let items = self
                .store
                .query_pk(self.store.ids.vault_secrets, &pk, None, true, 1024)?;
            for item in items {
                if let Some(AttributeValue::S(sk)) = item.get("sk") {
                    self.store
                        .delete_item(self.store.ids.vault_secrets, &pk, sk)?;
                }
            }
            self.audit.record(AuditInput {
                tenant: &meta.tenant,
                actor: caller.principal.arn(),
                action: sm_act::DELETE_SECRET,
                target: &meta.arn,
                outcome: "ok",
            })?;
            return Ok(json!({
                "ARN": meta.arn,
                "Name": meta.name,
                "DeletionDate": (now as f64) / 1000.0,
            }));
        }
        let days = body
            .get("RecoveryWindowInDays")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_RECOVERY_WINDOW_DAYS)
            .clamp(7, 30);
        let sched = now.saturating_add(days.saturating_mul(MS_PER_DAY));
        meta.deleted_at_ms = Some(now);
        meta.scheduled_deletion_ms = Some(sched);
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::DELETE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "ARN": meta.arn,
            "Name": meta.name,
            "DeletionDate": (sched as f64) / 1000.0,
        }))
    }

    fn restore_secret(&self, body: &Value, caller: &VerifiedCaller, branch: &str) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let mut meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::RESTORE_SECRET, &meta.arn, &meta.tags)?;
        meta.deleted_at_ms = None;
        meta.scheduled_deletion_ms = None;
        meta.last_changed_ms = now_ms();
        self.save_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::RESTORE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": meta.arn, "Name": meta.name }))
    }

    fn maybe_write_initial_value(
        &self,
        meta: &mut SecretMeta,
        body: &Value,
        _now: u64,
    ) -> Result<Option<String>> {
        if body.get("SecretString").is_none() && body.get("SecretBinary").is_none() {
            return Ok(None);
        }
        let (plain, is_bin) = extract_secret_bytes(body)?;
        let requested_id = body.get("ClientRequestToken").and_then(Value::as_str);
        let stages = vec!["AWSCURRENT".to_owned()];
        self.write_secret_version(meta, &plain, is_bin, requested_id, &stages)
            .map(Some)
    }

    fn write_secret_version(
        &self,
        meta: &mut SecretMeta,
        plaintext: &[u8],
        is_binary: bool,
        requested_id: Option<&str>,
        stages: &[String],
    ) -> Result<String> {
        let ver_num = meta.next_ver_num;
        meta.next_ver_num = meta.next_ver_num.saturating_add(1);
        let ver_id = match requested_id {
            Some(id) if !id.is_empty() => id.to_owned(),
            _ => {
                let mut raw = [0u8; 16];
                getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
                model::hex::encode(&raw)
            }
        };
        let dek = self.keys.tenant_dek(&meta.tenant)?;
        let aad = secret_aad(&meta.tenant, &meta.name, ver_num);
        let sealed = seal_aead(&dek, &aad, plaintext, 1)?;
        let now = now_ms();
        let rec = SecretVersionRecord {
            version_id: ver_id.clone(),
            version_num: ver_num,
            created_at_ms: now,
            sealed_b64: STANDARD.encode(&sealed),
            is_binary,
        };
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let sk = format!("{SK_VER_PREFIX}{ver_id}");
        self.store
            .put_json(self.store.ids.vault_secrets, &pk, &sk, &rec, |_| {})?;
        for st in stages {
            if st == "AWSCURRENT"
                && let Some(prev) = meta.version_stages.get("AWSCURRENT").cloned()
                && prev != ver_id
            {
                meta.version_stages.insert("AWSPREVIOUS".to_owned(), prev);
            }
            meta.version_stages.insert(st.clone(), ver_id.clone());
        }
        meta.last_changed_ms = now;
        Ok(ver_id)
    }

    fn select_version(
        &self,
        meta: &SecretMeta,
        body: &Value,
        as_of_ms: Option<u64>,
    ) -> Result<SecretVersionRecord> {
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        if let Some(as_of) = as_of_ms {
            let items = self.store.query_pk(
                self.store.ids.vault_secrets,
                &pk,
                Some(SK_VER_PREFIX),
                true,
                1024,
            )?;
            let mut best: Option<SecretVersionRecord> = None;
            for item in items {
                let ver: SecretVersionRecord = decode_payload(&item)?;
                if ver.created_at_ms <= as_of
                    && best
                        .as_ref()
                        .is_none_or(|b| ver.version_num > b.version_num)
                {
                    best = Some(ver);
                }
            }
            return best.ok_or(Error::NotFound);
        }
        let ver_id = if let Some(vid) = body.get("VersionId").and_then(Value::as_str) {
            vid.to_owned()
        } else {
            let stage = body
                .get("VersionStage")
                .and_then(Value::as_str)
                .unwrap_or("AWSCURRENT");
            meta.version_stages
                .get(stage)
                .cloned()
                .ok_or(Error::NotFound)?
        };
        self.store
            .get_json(
                self.store.ids.vault_secrets,
                &pk,
                &format!("{SK_VER_PREFIX}{ver_id}"),
            )?
            .ok_or(Error::NotFound)
    }

    pub(crate) fn resolve_existing(
        &self,
        tenant: &str,
        branch: &str,
        secret_id: &str,
    ) -> Result<SecretMeta> {
        let name = if secret_id.starts_with("arn:") {
            secret_id
                .split(":secret:")
                .nth(1)
                .ok_or_else(|| Error::InvalidArgument("invalid SecretId ARN".into()))?
        } else {
            secret_id
        };
        self.load_meta(tenant, branch, name)?.ok_or(Error::NotFound)
    }

    pub(crate) fn load_meta(
        &self,
        tenant: &str,
        branch: &str,
        name: &str,
    ) -> Result<Option<SecretMeta>> {
        let pk = secret_pk(tenant, branch, name);
        self.store
            .get_json(self.store.ids.vault_secrets, &pk, SK_META)
    }

    pub(crate) fn save_meta(&self, meta: &SecretMeta) -> Result<()> {
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let gsi_pk = format!("SECRET#{}", meta.tenant);
        self.store
            .put_json(self.store.ids.vault_secrets, &pk, SK_META, meta, |item| {
                item.insert("gsi_tenant_group_pk".to_owned(), AttributeValue::S(gsi_pk));
                item.insert(
                    "gsi_tenant_group_sk".to_owned(),
                    AttributeValue::S(format!("{}#{}", meta.branch, meta.name)),
                );
            })
    }

    fn secret_arn(&self, account_id: &str, name: &str) -> String {
        format!(
            "arn:gamja:secretsmanager:{}:{}:secret:{name}",
            self.region, account_id
        )
    }
}

pub(crate) fn secret_pk(tenant: &str, branch: &str, name: &str) -> String {
    format!("SECRET#{tenant}#{branch}#{name}")
}

pub(crate) fn normalize_branch(raw: Option<&str>) -> Result<String> {
    let b = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BRANCH);
    if b.contains('#') || b.contains('\0') {
        return Err(Error::InvalidArgument("invalid secret branch name".into()));
    }
    Ok(b.to_owned())
}

fn validate_secret_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 512 || name.contains("..") || name.contains('#') {
        return Err(Error::InvalidArgument("invalid secret name".into()));
    }
    Ok(())
}

pub(crate) fn req_str<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing field: {field}").into()))
}

fn extract_secret_bytes(body: &Value) -> Result<(Zeroizing<Vec<u8>>, bool)> {
    if let Some(s) = body.get("SecretString").and_then(Value::as_str) {
        return Ok((Zeroizing::new(s.as_bytes().to_vec()), false));
    }
    if let Some(b64) = body.get("SecretBinary").and_then(Value::as_str) {
        let bytes = STANDARD
            .decode(b64)
            .map_err(|_| Error::InvalidArgument("invalid SecretBinary base64".into()))?;
        return Ok((Zeroizing::new(bytes), true));
    }
    Err(Error::InvalidArgument(
        "must specify SecretString or SecretBinary".into(),
    ))
}

pub(crate) fn parse_tags_array(val: Option<&Value>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(arr) = val.and_then(Value::as_array) else {
        return Ok(out);
    };
    for item in arr {
        let k = req_str(item, "Key")?;
        let v = item.get("Value").and_then(Value::as_str).unwrap_or("");
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}

pub(crate) fn parse_string_list(val: Option<&Value>) -> Option<Vec<String>> {
    val.and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    })
}

pub(crate) fn meta_to_json(meta: &SecretMeta) -> Value {
    let tags: Vec<Value> = meta
        .tags
        .iter()
        .map(|(k, v)| json!({ "Key": k, "Value": v }))
        .collect();
    let mut ver_map = serde_json::Map::new();
    for (stage, vid) in &meta.version_stages {
        ver_map
            .entry(vid.clone())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .into_iter()
            .for_each(|arr| arr.push(Value::String(stage.clone())));
    }
    let mut out = json!({
        "ARN": meta.arn,
        "Name": meta.name,
        "Description": meta.description,
        "KmsKeyId": meta.kms_key_id,
        "Tags": tags,
        "CreatedDate": (meta.created_at_ms as f64) / 1000.0,
        "LastChangedDate": (meta.last_changed_ms as f64) / 1000.0,
        "VersionIdsToStages": Value::Object(ver_map),
    });
    if let Some(del) = meta.deleted_at_ms {
        out["DeletedDate"] = json!((del as f64) / 1000.0);
    }
    out
}
