//! Gamja-native control-plane target routing (`GamjaFunction_20260101.*`) for DLQ inspection and redrive.
#![forbid(unsafe_code)]

use contracts::iam_actions::lambda as action;
use http::{HeaderName, Method};

use super::{
    error::{FunctionError, FunctionResult},
    router::{LambdaRoute, RouteAuthorization},
    validation::{function_arn, validate_function_name},
    wire::{LambdaHttpRequest, header_str, parse_body},
};
use crate::dlq::{ListDeadLettersRequest, RedriveDeadLettersRequest};

/// Gamja-native `X-Amz-Target` prefix for Function control-plane DLQ APIs.
pub const GAMJA_FUNCTION_TARGET_PREFIX: &str = "GamjaFunction_20260101.";

const X_AMZ_TARGET: HeaderName = HeaderName::from_static(contracts::headers::amz::TARGET);

/// Parse a `POST /` request carrying `X-Amz-Target: GamjaFunction_20260101.<Op>`.
/// Returns `Ok(None)` when the header is absent so standard Lambda REST routes proceed.
pub(super) fn parse_gamja_target_route(
    req: &LambdaHttpRequest,
    region: &str,
    namespace: &str,
) -> FunctionResult<Option<(RouteAuthorization, LambdaRoute)>> {
    let Some(target) = header_str(&req.headers, &X_AMZ_TARGET)? else {
        return Ok(None);
    };
    let Some(op) = target.strip_prefix(GAMJA_FUNCTION_TARGET_PREFIX) else {
        return Ok(None);
    };
    if req.method != Method::POST {
        return Err(FunctionError::ResourceNotFound(
            "GamjaFunction target operations require HTTP POST".into(),
        ));
    }
    let path = req.path.strip_suffix('/').unwrap_or(&req.path);
    if !path.is_empty() {
        return Err(FunctionError::ResourceNotFound(
            "GamjaFunction target operations require root path '/'".into(),
        ));
    }
    match op {
        "ListDeadLetters" => {
            let body: ListDeadLettersRequest = parse_body(&req.body)?;
            let resource_arn = target_function_arn(region, namespace, body.function.as_deref())?;
            Ok(Some((
                RouteAuthorization::new(action::LIST_DEAD_LETTERS, resource_arn),
                LambdaRoute::ListDeadLetters(body),
            )))
        }
        "RedriveDeadLetters" => {
            let body: RedriveDeadLettersRequest = parse_body(&req.body)?;
            if body.max_messages == Some(0) {
                return Err(FunctionError::invalid("max_messages must be at least 1"));
            }
            let resource_arn = target_function_arn(region, namespace, body.function.as_deref())?;
            Ok(Some((
                RouteAuthorization::new(action::REDRIVE_DEAD_LETTERS, resource_arn),
                LambdaRoute::RedriveDeadLetters(body),
            )))
        }
        _ => Err(FunctionError::ResourceNotFound(format!(
            "Unknown GamjaFunction API operation '{op}'"
        ))),
    }
}

fn target_function_arn(
    region: &str,
    namespace: &str,
    function: Option<&str>,
) -> FunctionResult<String> {
    let name = match function {
        Some(name) => {
            validate_function_name(name)?;
            name
        }
        None => "*",
    };
    Ok(function_arn(region, namespace, name, None).to_gamja_arn())
}

impl LambdaRoute {
    /// Whether the route commits metadata or bundle changes.
    pub const fn is_mutation(&self) -> bool {
        match self {
            Self::EventSourceMapping(esm) => esm.is_mutation(),
            Self::Policy(policy) => policy.is_mutation(),
            other => matches!(
                other,
                Self::CreateFunction { .. }
                    | Self::UpdateFunctionCode { .. }
                    | Self::UpdateFunctionConfiguration { .. }
                    | Self::DeleteFunction(_)
                    | Self::PublishVersion { .. }
                    | Self::CreateAlias { .. }
                    | Self::UpdateAlias { .. }
                    | Self::DeleteAlias { .. }
                    | Self::TagResource { .. }
                    | Self::UntagResource { .. }
                    | Self::PutFunctionEventInvokeConfig { .. }
                    | Self::UpdateFunctionEventInvokeConfig { .. }
                    | Self::DeleteFunctionEventInvokeConfig(_)
                    | Self::RedriveDeadLetters(_)
            ),
        }
    }

    /// Whether the route belongs to the control plane (#795) rather than the invocation data plane.
    pub const fn is_control_plane(&self) -> bool {
        !matches!(self, Self::Invoke { .. })
    }
}
