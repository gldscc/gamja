//! Secondary AWS KMS operations: asymmetric verify/public-key, rotation, and resource tags.

use crate::{
    audit::AuditInput,
    authz_bridge::VerifiedCaller,
    crypto::csprng_bytes,
    kms::{KmsService, PK_ALIAS_PREFIX, SK_META, alias_pk, key_meta_json, parse_kms_tags, req_str},
    kms_crypto::verify_with_key,
    tables::decode_payload,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{authz::MAX_PRINCIPAL_TAGS, iam_actions::kms as kms_act, table::AttributeValue};
use model::{Error, Result, time::now_ms};
use serde_json::{Value, json};
use std::collections::BTreeMap;

impl KmsService {
    pub(crate) fn delete_alias(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let tenant = caller.principal.namespace();
        let alias_name = req_str(body, "AliasName")?;
        let alias_arn = format!(
            "arn:gamja:kms:{}:{}:{alias_name}",
            self.region, caller.account_id
        );
        self.authz
            .authorize_caller(caller, kms_act::DELETE_ALIAS, &alias_arn, &BTreeMap::new())?;
        self.store.delete_item(
            self.store.ids.vault_secrets,
            &alias_pk(tenant, alias_name),
            SK_META,
        )?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::DELETE_ALIAS,
            target: alias_name,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn list_aliases(&self, caller: &VerifiedCaller) -> Result<Value> {
        let tenant = caller.principal.namespace();
        self.authz
            .authorize_caller(caller, kms_act::LIST_ALIASES, "*", &BTreeMap::new())?;
        let prefix = format!("{PK_ALIAS_PREFIX}{tenant}#");
        let items = self.store.scan_all(self.store.ids.vault_secrets, 1024)?;
        let mut out = Vec::new();
        for item in items {
            if let Some(AttributeValue::S(pk)) = item.get("pk")
                && pk.starts_with(&prefix)
            {
                let rec: crate::kms::KmsAliasRecord = decode_payload(&item)?;
                out.push(json!({
                    "AliasName": rec.alias_name,
                    "AliasArn": rec.alias_arn,
                    "TargetKeyId": rec.target_key_id,
                }));
            }
        }
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::LIST_ALIASES,
            target: "*",
            outcome: "ok",
        })?;
        Ok(json!({ "Aliases": out, "Truncated": false }))
    }

    pub(crate) fn describe_key(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::DESCRIBE_KEY, &meta.arn, &meta.tags)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::DESCRIBE_KEY,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "KeyMetadata": key_meta_json(&meta) }))
    }

    pub(crate) fn list_keys(&self, caller: &VerifiedCaller) -> Result<Value> {
        let tenant = caller.principal.namespace();
        self.authz
            .authorize_caller(caller, kms_act::LIST_KEYS, "*", &BTreeMap::new())?;
        let prefix = format!("KMS#KEY#{tenant}#");
        let items = self.store.scan_all(self.store.ids.vault_secrets, 1024)?;
        let mut out = Vec::new();
        for item in items {
            if item.get("sk") == Some(&AttributeValue::S(SK_META.to_owned()))
                && let Some(AttributeValue::S(pk)) = item.get("pk")
                && pk.starts_with(&prefix)
            {
                let meta: crate::kms::KmsKeyMeta = decode_payload(&item)?;
                out.push(json!({ "KeyId": meta.key_id, "KeyArn": meta.arn }));
            }
        }
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::LIST_KEYS,
            target: "*",
            outcome: "ok",
        })?;
        Ok(json!({ "Keys": out, "Truncated": false }))
    }

    pub(crate) fn verify(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::VERIFY, &meta.arn, &meta.tags)?;
        let spki_b64 = meta
            .public_key_spki_b64
            .as_deref()
            .ok_or_else(|| Error::InvalidArgument("key has no public key".into()))?;
        let spki = STANDARD
            .decode(spki_b64)
            .map_err(|_| Error::corruption("corrupt SPKI base64"))?;
        let msg = STANDARD
            .decode(req_str(body, "Message")?)
            .map_err(|_| Error::InvalidArgument("invalid Message base64".into()))?;
        let sig = STANDARD
            .decode(req_str(body, "Signature")?)
            .map_err(|_| Error::InvalidArgument("invalid Signature base64".into()))?;
        let alg = req_str(body, "SigningAlgorithm")?;
        let valid = verify_with_key(&meta.key_spec, &spki, &msg, &sig, alg)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::VERIFY,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "SignatureValid": valid,
            "SigningAlgorithm": alg,
        }))
    }

    pub(crate) fn get_public_key(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::GET_PUBLIC_KEY, &meta.arn, &meta.tags)?;
        let spki_b64 = meta
            .public_key_spki_b64
            .as_deref()
            .ok_or_else(|| Error::InvalidArgument("key has no public key".into()))?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::GET_PUBLIC_KEY,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "PublicKey": spki_b64,
            "KeySpec": meta.key_spec,
            "KeyUsage": meta.key_usage,
        }))
    }

    pub(crate) fn enable_key_rotation(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
    ) -> Result<Value> {
        let mut meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.require_symmetric(&meta)?;
        self.authz
            .authorize_caller(caller, kms_act::ENABLE_KEY_ROTATION, &meta.arn, &meta.tags)?;
        let next_ver = meta.active_version.saturating_add(1);
        let new_mat = csprng_bytes::<32>()?;
        self.store_key_version(
            &meta.tenant,
            &meta.key_id,
            next_ver,
            new_mat.as_ref(),
            now_ms(),
        )?;
        meta.active_version = next_ver;
        meta.rotation_enabled = true;
        self.save_key_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::ENABLE_KEY_ROTATION,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn get_key_rotation_status(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
    ) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz.authorize_caller(
            caller,
            kms_act::GET_KEY_ROTATION_STATUS,
            &meta.arn,
            &meta.tags,
        )?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::GET_KEY_ROTATION_STATUS,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "KeyRotationEnabled": meta.rotation_enabled,
        }))
    }

    pub(crate) fn tag_resource(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let mut meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        let tags = parse_kms_tags(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, kms_act::TAG_RESOURCE, &meta.arn, &tags)?;
        for (k, v) in tags {
            meta.tags.insert(k, v);
        }
        if meta.tags.len() > MAX_PRINCIPAL_TAGS {
            return Err(Error::InvalidArgument("too many KMS tags".into()));
        }
        self.save_key_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::TAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn untag_resource(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let mut meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::UNTAG_RESOURCE, &meta.arn, &meta.tags)?;
        if let Some(arr) = body.get("TagKeys").and_then(Value::as_array) {
            for k in arr.iter().filter_map(Value::as_str) {
                meta.tags.remove(k);
            }
        }
        self.save_key_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::UNTAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }
}
