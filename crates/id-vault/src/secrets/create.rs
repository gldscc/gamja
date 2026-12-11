//! Atomic secret creation shared by the public API and the one-way import.

use super::*;
use crate::tables::encode_json_item;
use contracts::table::{
    ConditionExpr, MAX_PLATFORM_ITEM_BYTES, TransactWriteAction, TransactWriteReq,
};

impl SecretsManager {
    pub(crate) fn create_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let name = req_str(body, "Name")?;
        validate_secret_name(name)?;
        let tenant = caller.principal.namespace();
        let mut meta = self.new_meta(tenant, &caller.account_id, branch, name);
        meta.tags = parse_tags_array(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, sm_act::CREATE_SECRET, &meta.arn, &meta.tags)?;
        if self.load_meta(tenant, branch, name)?.is_some() {
            return Err(Error::Conflict(
                format!("secret '{name}' already exists").into(),
            ));
        }
        meta.description = body
            .get("Description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        meta.kms_key_id = body
            .get("KmsKeyId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = if body.get("SecretString").is_some() || body.get("SecretBinary").is_some() {
            let (plain, is_binary) = extract_secret_bytes(body)?;
            let requested_id = body.get("ClientRequestToken").and_then(Value::as_str);
            Some(self.prepare_secret_version(
                &mut meta,
                &plain,
                is_binary,
                requested_id,
                &["AWSCURRENT".to_owned()],
            )?)
        } else {
            None
        };
        self.commit_secret_creation(&meta, version.as_ref())?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: sm_act::CREATE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({"ARN": meta.arn, "Name": name, "VersionId": version.map(|v| v.version_id)}))
    }

    pub(super) fn new_meta(
        &self,
        tenant: &str,
        account_id: &str,
        branch: &str,
        name: &str,
    ) -> SecretMeta {
        let now = now_ms();
        SecretMeta {
            tenant: tenant.to_owned(),
            branch: branch.to_owned(),
            name: name.to_owned(),
            arn: self.secret_arn(account_id, name),
            description: None,
            kms_key_id: None,
            tags: BTreeMap::new(),
            created_at_ms: now,
            last_changed_ms: now,
            deleted_at_ms: None,
            scheduled_deletion_ms: None,
            next_ver_num: 1,
            version_stages: BTreeMap::new(),
        }
    }

    /// The metadata is the uniqueness authority. Commit its conditional insert and initial
    /// version together so a lost race or failed creation leaves no orphan version behind.
    pub(super) fn commit_secret_creation(
        &self,
        meta: &SecretMeta,
        version: Option<&SecretVersionRecord>,
    ) -> Result<()> {
        let table_id = self.store.ids.vault_secrets;
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let mut items = vec![TransactWriteAction::Put {
            table_id,
            item: encode_json_item(&pk, SK_META, meta, |item| add_meta_index(meta, item))?,
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
        }];
        if let Some(version) = version {
            items.push(TransactWriteAction::Put {
                table_id,
                item: encode_json_item(
                    &pk,
                    &format!("{SK_VER_PREFIX}{}", version.version_id),
                    version,
                    |_| {},
                )?,
                condition: None,
            });
        }
        let req = TransactWriteReq {
            client_request_token: None,
            items,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.store.table.transact_write(&req)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};
    use contracts::table::{ConditionCheck, TableConflict};

    #[tokio::test]
    async fn losing_create_transaction_leaves_no_extra_version() {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x5a; 32])))
            .await
            .unwrap();
        vault.svc.bootstrap_auto_unseal().unwrap();
        let manager = &vault.svc.secrets;
        let mut first = manager.new_meta(
            "root",
            "000000000000",
            DEFAULT_BRANCH,
            "_gamja/auto-rag/docs",
        );
        let mut second = first.clone();
        let stages = ["AWSCURRENT".to_owned()];
        let v1 = manager
            .prepare_secret_version(&mut first, b"first", false, Some("first"), &stages)
            .unwrap();
        let v2 = manager
            .prepare_secret_version(&mut second, b"second", false, Some("second"), &stages)
            .unwrap();
        manager.commit_secret_creation(&first, Some(&v1)).unwrap();
        let err = manager
            .commit_secret_creation(&second, Some(&v2))
            .unwrap_err();
        assert_eq!(
            TableConflict::of(&err),
            Some(TableConflict::Condition(ConditionCheck::TxPut))
        );
        let pk = secret_pk("root", DEFAULT_BRANCH, &first.name);
        let rows = manager
            .store
            .query_pk(manager.store.ids.vault_secrets, &pk, None, true, 10)
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            manager
                .load_meta("root", DEFAULT_BRANCH, &first.name)
                .unwrap()
                .unwrap()
                .version_stages
                .get("AWSCURRENT"),
            Some(&v1.version_id)
        );
        assert!(
            manager
                .store
                .get_item(manager.store.ids.vault_secrets, &pk, "VER#second")
                .unwrap()
                .is_none()
        );
    }
}
