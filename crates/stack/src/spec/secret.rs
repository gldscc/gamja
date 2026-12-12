use super::{FunctionSpec, validate::pointer};
use super::{
    OutputsSpec, RdbDatabaseSpec, RdbRoleSpec, SpecError, SpecErrorKind, StackSpec, ValidatedStack,
};
use contracts::authz::parse_arn;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// A concrete Secrets Manager ARN, never a raw credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct SecretArn(String);

impl TryFrom<String> for SecretArn {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let arn = parse_arn(&raw).map_err(|_| "expected a concrete Secrets Manager ARN")?;
        if arn.service != "secretsmanager" || arn.namespace.is_empty() || raw.contains(['*', '?']) {
            return Err("expected a concrete Secrets Manager ARN");
        }
        Ok(Self(raw))
    }
}

impl From<SecretArn> for String {
    fn from(value: SecretArn) -> Self {
        value.0
    }
}

impl SecretArn {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretArn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Only the operator may resolve Kubernetes references; neither variant
/// contains plaintext credential material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum SecretRef {
    SecretArn { secret_arn: SecretArn },
    KubernetesSecret { secret_key_ref: SecretKeyRef },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretKeyRef {
    pub name: String,
    pub key: String,
}

/// The engine's only secret-reference representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolvedSecretRef {
    pub secret_arn: SecretArn,
}

mod sealed {
    pub trait Sealed {}
}

/// Only reference types defined by this module can parameterize a stack.
pub trait SecretReference: sealed::Sealed {}
impl sealed::Sealed for SecretRef {}
impl SecretReference for SecretRef {}
impl sealed::Sealed for ResolvedSecretRef {}
impl SecretReference for ResolvedSecretRef {}

/// Sealed input for the future engine; Kubernetes references are impossible
/// even at the field-type level. This newtype has no deserialization or
/// mutable accessor, and construction requires a validated stack.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ResolvedStackSpec(StackSpec<ResolvedSecretRef>);

impl ResolvedStackSpec {
    pub fn as_spec(&self) -> &StackSpec<ResolvedSecretRef> {
        &self.0
    }
}

fn resolved(value: SecretRef, path: &str) -> Result<ResolvedSecretRef, SpecError> {
    match value {
        SecretRef::SecretArn { secret_arn } => Ok(ResolvedSecretRef { secret_arn }),
        SecretRef::KubernetesSecret { .. } => Err(SpecError::new(
            path,
            SpecErrorKind::UnresolvedSecret,
            "Kubernetes secret reference must be resolved by the operator",
        )),
    }
}

fn resolved_map(
    values: BTreeMap<String, SecretRef>,
    path: &str,
) -> Result<BTreeMap<String, ResolvedSecretRef>, SpecError> {
    values
        .into_iter()
        .map(|(key, value)| {
            let field_path = pointer(path, &key);
            Ok((key, resolved(value, &field_path)?))
        })
        .collect()
}

fn resolved_function(
    spec: FunctionSpec,
    path: &str,
) -> Result<FunctionSpec<ResolvedSecretRef>, SpecError> {
    Ok(FunctionSpec {
        name: spec.name,
        deletion_policy: spec.deletion_policy,
        adopt: spec.adopt,
        on_branch: spec.on_branch,
        runtime: spec.runtime,
        handler: spec.handler,
        code: spec.code,
        memory_mb: spec.memory_mb,
        timeout_s: spec.timeout_s,
        env: spec.env,
        secrets: resolved_map(spec.secrets, &pointer(path, "secrets"))?,
        role: spec.role,
    })
}

fn resolved_database(
    spec: RdbDatabaseSpec,
    path: &str,
) -> Result<RdbDatabaseSpec<ResolvedSecretRef>, SpecError> {
    let admin_secret = resolved(spec.admin_secret, &pointer(path, "adminSecret"))?;
    let roles = spec
        .roles
        .into_iter()
        .map(|(name, role)| {
            let password_path = pointer(&pointer(&pointer(path, "roles"), &name), "password");
            let password = role
                .password
                .map(|value| resolved(value, &password_path))
                .transpose()?;
            Ok((
                name,
                RdbRoleSpec {
                    login: role.login,
                    password,
                    member_of: role.member_of,
                },
            ))
        })
        .collect::<Result<_, SpecError>>()?;
    Ok(RdbDatabaseSpec {
        name: spec.name,
        deletion_policy: spec.deletion_policy,
        adopt: spec.adopt,
        on_branch: spec.on_branch,
        cluster: spec.cluster,
        admin_secret,
        extensions: spec.extensions,
        roles,
    })
}

impl TryFrom<ValidatedStack> for ResolvedStackSpec {
    type Error = SpecError;

    fn try_from(validated: ValidatedStack) -> Result<Self, Self::Error> {
        let spec = validated.into_spec();
        let rdb = spec
            .rdb
            .into_iter()
            .map(|(name, db)| {
                let value = resolved_database(db, &pointer("/rdb", &name))?;
                Ok((name, value))
            })
            .collect::<Result<_, SpecError>>()?;
        let functions = spec
            .functions
            .into_iter()
            .map(|(name, function)| {
                let value = resolved_function(function, &pointer("/functions", &name))?;
                Ok((name, value))
            })
            .collect::<Result<_, SpecError>>()?;
        let outputs = OutputsSpec {
            app_role: spec.outputs.app_role,
            export_secrets: resolved_map(spec.outputs.export_secrets, "/outputs/exportSecrets")?,
        };
        Ok(Self(StackSpec {
            api_version: spec.api_version,
            name: spec.name,
            account: spec.account,
            role_arn: spec.role_arn,
            code_bucket: spec.code_bucket,
            buckets: spec.buckets,
            tables: spec.tables,
            rdb,
            kv: spec.kv,
            queues: spec.queues,
            functions,
            triggers: spec.triggers,
            iam: spec.iam,
            outputs,
        }))
    }
}
