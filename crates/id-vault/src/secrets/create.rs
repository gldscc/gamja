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
        let meta = self.authorize_secret_creation(body, caller, branch)?;
        if self.load_meta(&meta.tenant, branch, &meta.name)?.is_some() {
            return Err(Error::Conflict(
                format!("secret '{}' already exists", meta.name).into(),
            ));
        }
        self.create_authorized_secret(body, caller, meta)
    }

    pub(crate) fn write_vault_secret(
        &self,
        path: &str,
        secret_string: String,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let tenant = caller.principal.namespace();
        let req = json!({ "Name": path, "SecretString": secret_string });
        match self.load_meta(tenant, branch, path)? {
            Some(meta) => {
                // Vault checks literal paths first, but existing ARN IDs target the named secret.
                let name = secret_name(path)?;
                let target = if name != path {
                    self.load_meta(tenant, branch, name)?
                        .ok_or(Error::NotFound)?
                } else {
                    meta
                };
                self.put_secret_value(&req, caller, target)
            }
            None => {
                let meta = self.authorize_secret_creation(&req, caller, branch)?;
                self.create_authorized_secret(&req, caller, meta)
            }
        }
    }

    fn authorize_secret_creation(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<SecretMeta> {
        let name = req_str(body, "Name")?;
        validate_secret_name(name)?;
        let tenant = caller.principal.namespace();
        let mut meta = self.new_meta(tenant, &caller.account_id, branch, name);
        meta.tags = parse_tags_array(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, sm_act::CREATE_SECRET, &meta.arn, &meta.tags)?;
        Ok(meta)
    }

    fn create_authorized_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        mut meta: SecretMeta,
    ) -> Result<Value> {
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
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::CREATE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({"ARN": meta.arn, "Name": meta.name, "VersionId": version.map(|v| v.version_id)}))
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

    async fn kv_caller(svc: &crate::IdVaultService) -> Result<VerifiedCaller> {
        use auth::{
            sigv4::{SigV4Request, sign_request},
            static_key::CreateStaticKeyRequest,
        };
        use transport::public_client::credentials::Credentials;

        let key = svc.authority.create_static_key_as_root(CreateStaticKeyRequest {
            name: "kv-write".into(),
            description: String::new(),
            namespace: None,
            role_arn: None,
            expires_at: None,
            policy_json: Some(json!({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Resource": "*",
                    "Action": [sm_act::CREATE_SECRET, sm_act::PUT_SECRET_VALUE, sm_act::DELETE_SECRET]}]
            }).to_string()),
        }).await?;
        let credentials = Credentials {
            access_key_id: key.access_key,
            secret_access_key: key.secret_access_key,
            session_token: None,
            expires_at: None,
        };
        let mut request = http::Request::post("https://id.gamja.test/")
            .body(bytes::Bytes::new())
            .unwrap();
        let service = "secretsmanager";
        sign_request(
            &mut request,
            &credentials,
            &svc.secrets.region,
            service,
            model::time::now_secs(),
        )
        .unwrap();
        svc.secrets
            .authz
            .verify_sigv4(
                SigV4Request {
                    method: "POST",
                    path: "/",
                    query: "",
                    headers: request.headers(),
                    body: &[],
                },
                &[service],
            )
            .await
    }

    #[tokio::test]
    async fn vault_put_reads_metadata_once_and_respects_deletion() -> Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x52; 32]))).await?;
        vault.svc.bootstrap_auto_unseal()?;
        let manager = &vault.svc.secrets;
        let caller = kv_caller(&vault.svc).await?;
        let opts = SecretRequestOpts {
            branch: Some("dev".into()),
            as_of_ms: None,
        };
        let path = "app/token";
        let metrics = || {
            manager
                .store
                .table
                .table_metrics(manager.store.ids.vault_secrets)
        };
        let put =
            |value| manager.vault_kv_put(path, &json!({"data": {"value": value}}), &caller, &opts);
        let before = metrics()?.read_ops_total;
        let first = put(1)?;
        assert_eq!(metrics()?.read_ops_total, before + 1);
        let second = put(2)?;
        assert_eq!(metrics()?.read_ops_total, before + 2);
        let meta = manager.resolve_existing(caller.principal.namespace(), "dev", path)?;
        assert_eq!(meta.version_stages["AWSPREVIOUS"], first["data"]["version"]);
        assert_eq!(meta.version_stages["AWSCURRENT"], second["data"]["version"]);

        // An ARN-shaped path is created literally, then resolves its named target on update.
        manager.vault_kv_put(&meta.arn, &json!(3), &caller, &opts)?;
        let by_arn = manager.vault_kv_put(&meta.arn, &json!(4), &caller, &opts)?;
        let updated = manager.resolve_existing(caller.principal.namespace(), "dev", path)?;
        assert_eq!(
            updated.version_stages["AWSCURRENT"],
            by_arn["data"]["version"]
        );

        manager.handle_target("DeleteSecret", &json!({"SecretId": path}), &caller, &opts)?;
        let deleted = metrics()?;
        assert!(matches!(put(5), Err(Error::Conflict(_))));
        assert_eq!(metrics()?.read_ops_total, deleted.read_ops_total + 1);
        assert_eq!(metrics()?.write_ops_total, deleted.write_ops_total);
        assert!(matches!(
            manager.vault_kv_put("bad#path", &json!({}), &caller, &opts),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }
}
