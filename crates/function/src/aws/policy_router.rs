//! AWS Lambda REST-JSON resource-based policy routes (`AddPermission`, `GetPolicy`, `RemovePermission`).

use super::{
    error::{FunctionError, FunctionResult},
    router::{LambdaRoute, RouteAuthorization},
    validation::{FunctionTarget, Qualifier, function_arn, parse_function_target},
    wire::{LambdaHttpRequest, Query, parse_body},
};
use contracts::iam_actions::lambda as action;
use serde::{Deserialize, Serialize};

/// Parsed Lambda resource-based policy operation.
pub enum PolicyRoute {
    AddPermission {
        target: FunctionTarget,
        request: AddPermissionRequest,
    },
    GetPolicy(FunctionTarget),
    RemovePermission {
        target: FunctionTarget,
        statement_id: String,
        revision_id: Option<String>,
    },
}

impl PolicyRoute {
    pub(super) const fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::AddPermission { .. } | Self::RemovePermission { .. }
        )
    }
}

/// Wire body for `POST /2015-03-31/functions/{name}/policy`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct AddPermissionRequest {
    pub statement_id: String,
    pub action: String,
    pub principal: String,
    #[serde(default)]
    pub source_arn: Option<String>,
    #[serde(default)]
    pub source_account: Option<String>,
    #[serde(default)]
    pub revision_id: Option<String>,
}

/// Wire response for `POST /2015-03-31/functions/{name}/policy` (`201 Created`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AddPermissionResponse {
    pub statement: String,
}

/// Wire response for `GET /2015-03-31/functions/{name}/policy` (`200 OK`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetPolicyResponse {
    pub policy: String,
    pub revision_id: String,
}

pub(super) fn parse_policy_route(
    req: &LambdaHttpRequest,
    query: &Query,
    region: &str,
    namespace: &str,
    raw_name: &str,
    rest: &[&str],
) -> FunctionResult<(RouteAuthorization, LambdaRoute)> {
    let mut target = parse_function_target(raw_name, region, namespace)?;
    if let Some(raw_q) = query.get("Qualifier")? {
        let q = Qualifier::parse(raw_q)?;
        if let Some(existing) = &target.qualifier
            && existing != &q
        {
            return Err(FunctionError::invalid(
                "The qualifier specified in the ARN does not match the Qualifier query parameter",
            ));
        }
        target.qualifier = Some(q);
    }
    let arn = function_arn(
        region,
        namespace,
        &target.name,
        target
            .qualifier
            .as_ref()
            .map(|q| q as &dyn std::fmt::Display),
    )
    .to_gamja_arn();
    match (req.method.as_str(), rest) {
        ("POST", []) => {
            let request: AddPermissionRequest = parse_body(&req.body)?;
            Ok((
                RouteAuthorization::new(action::ADD_PERMISSION, arn),
                LambdaRoute::Policy(PolicyRoute::AddPermission { target, request }),
            ))
        }
        ("GET", []) => Ok((
            RouteAuthorization::new(action::GET_POLICY, arn),
            LambdaRoute::Policy(PolicyRoute::GetPolicy(target)),
        )),
        ("DELETE", [statement_id]) => {
            let revision_id = query.get("RevisionId")?.map(str::to_owned);
            Ok((
                RouteAuthorization::new(action::REMOVE_PERMISSION, arn),
                LambdaRoute::Policy(PolicyRoute::RemovePermission {
                    target,
                    statement_id: (*statement_id).to_owned(),
                    revision_id,
                }),
            ))
        }
        _ => Err(FunctionError::ResourceNotFound(
            "Unknown Lambda API operation".into(),
        )),
    }
}
