//! Strict IAM JSON document parsing, limit enforcement, and scope validation.

use super::{
    matcher::GlobMatcher,
    model::{CompiledIamPolicy, CompiledStatement, Effect, PolicyLimits, PolicyScope},
};
use model::{Error, Result};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Document {
    #[serde(default)]
    version: Option<String>,
    statement: OneOrMore<Statement>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum OneOrMore<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMore<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Statement {
    #[serde(default)]
    sid: Option<String>,
    effect: Effect,
    action: OneOrMore<String>,
    resource: OneOrMore<String>,
}

impl CompiledIamPolicy {
    /// Parse, validate against `limits` and `scope`, and pre-compile an IAM JSON policy.
    pub fn from_json(json: &str, limits: PolicyLimits, scope: PolicyScope) -> Result<Self> {
        if json.len() > limits.max_json_bytes {
            return Err(Error::InvalidArgument(
                "IAM policy exceeds maximum size".into(),
            ));
        }
        let document: Document = serde_json::from_str(json).map_err(|_| {
            Error::InvalidArgument("invalid or unsupported IAM policy fields".into())
        })?;
        if document
            .version
            .as_deref()
            .is_some_and(|version| version != "2012-10-17")
        {
            return Err(Error::InvalidArgument(
                "unsupported IAM policy version".into(),
            ));
        }
        let statements = document.statement.into_vec();
        if statements.is_empty() || statements.len() > limits.max_statements {
            return Err(Error::InvalidArgument(
                "IAM policy statement count out of bounds".into(),
            ));
        }
        let mut compiled = Vec::with_capacity(statements.len());
        for statement in statements {
            if statement
                .sid
                .as_ref()
                .is_some_and(|sid| sid.len() > limits.max_sid_bytes)
            {
                return Err(Error::InvalidArgument(
                    "IAM policy Sid exceeds maximum length".into(),
                ));
            }
            let actions = compile_actions(statement.action.into_vec(), limits, scope)?;
            let resources = compile_resources(statement.resource.into_vec(), limits, scope)?;
            compiled.push(CompiledStatement {
                effect: statement.effect,
                actions,
                resources,
            });
        }
        Ok(Self {
            statements: compiled,
        })
    }
}

fn compile_actions(
    raw_actions: Vec<String>,
    limits: PolicyLimits,
    scope: PolicyScope,
) -> Result<Vec<GlobMatcher>> {
    if raw_actions.is_empty() || raw_actions.len() > limits.max_actions {
        return Err(Error::InvalidArgument(
            "invalid IAM policy action count".into(),
        ));
    }
    let mut actions = Vec::with_capacity(raw_actions.len());
    for mut action in raw_actions {
        action.make_ascii_lowercase();
        let valid_scope = match scope {
            PolicyScope::S3 => action.starts_with("s3:") || action == "*",
            PolicyScope::MultiService => is_multi_service_action(&action),
            PolicyScope::Any => true,
        };
        if action.is_empty() || action.len() > limits.max_action_bytes || !valid_scope {
            return Err(Error::InvalidArgument(
                "unsupported IAM policy action".into(),
            ));
        }
        actions.push(GlobMatcher::compile(&action));
    }
    Ok(actions)
}

fn compile_resources(
    raw_resources: Vec<String>,
    limits: PolicyLimits,
    scope: PolicyScope,
) -> Result<Vec<GlobMatcher>> {
    if raw_resources.is_empty() || raw_resources.len() > limits.max_resources {
        return Err(Error::InvalidArgument(
            "invalid IAM policy resource count".into(),
        ));
    }
    let mut resources = Vec::with_capacity(raw_resources.len());
    for resource in raw_resources {
        let valid_scope = match scope {
            PolicyScope::S3 => resource.starts_with("arn:aws:s3:::") || resource == "*",
            PolicyScope::MultiService => is_multi_service_resource(&resource),
            PolicyScope::Any => true,
        };
        if resource.is_empty() || resource.len() > limits.max_resource_bytes || !valid_scope {
            return Err(Error::InvalidArgument("invalid IAM policy resource".into()));
        }
        resources.push(GlobMatcher::compile(&resource));
    }
    Ok(resources)
}

fn is_multi_service_action(action: &str) -> bool {
    action == "*"
        || action.starts_with("s3:")
        || action.starts_with("dynamodb:")
        || action.starts_with("gamjavector:")
        || action == "sts:assumerole"
        || action == "sts:getcalleridentity"
}

fn is_multi_service_resource(resource: &str) -> bool {
    resource == "*"
        || resource.starts_with("arn:aws:s3:::")
        || (resource.starts_with("arn:aws:dynamodb:") && resource.contains(":table/"))
        || resource.starts_with("arn:aws:gamjavector:")
        || (resource.starts_with("arn:aws:iam:") && resource.contains(":role/"))
}
