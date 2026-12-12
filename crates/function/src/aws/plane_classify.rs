//! Single-source-of-truth Lambda HTTP method+segment route table shared by the router
//! ([`super::router::classify_request`]), body-limit selector, and plane/freshness classifier.

use super::{
    dlq_router::{GAMJA_FUNCTION_TARGET_PREFIX, X_AMZ_TARGET},
    error::{FunctionError, FunctionResult},
    esm_router::EVENT_SOURCE_MAPPINGS_PREFIX,
    router::{
        EVENT_INVOKE_FUNCTIONS_PREFIX, FUNCTIONS_PREFIX, TAGS_PREFIX, decode_segments,
        normalize_path, unknown_operation,
    },
    wire::header_str,
};
use http::{HeaderMap, Method};

/// Coarse route plane/freshness family derived directly from the router's canonical route table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutePlaneKind {
    Invoke,
    ControlRead,
    ControlWrite,
    Unknown,
}

/// Canonical `(method, path, X-Amz-Target)` route match shared by `classify_request`,
/// `request_body_limit`, and `classify_route_plane`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RouteMatch {
    ListInvocations,
    GetInvocation,
    ListDeadLetters,
    RedriveDeadLetters,
    CreateFunction,
    ListFunctions,
    GetFunction(String),
    DeleteFunction(String),
    GetFunctionConfiguration(String),
    UpdateFunctionConfiguration(String),
    UpdateFunctionCode(String),
    PublishVersion(String),
    ListVersionsByFunction(String),
    Invoke(String),
    CreateAlias(String),
    ListAliases(String),
    GetAlias { name: String, alias: String },
    UpdateAlias { name: String, alias: String },
    DeleteAlias { name: String, alias: String },
    AddPermission(String),
    GetPolicy(String),
    RemovePermission { name: String, statement_id: String },
    PutFunctionEventInvokeConfig(String),
    GetFunctionEventInvokeConfig(String),
    UpdateFunctionEventInvokeConfig(String),
    DeleteFunctionEventInvokeConfig(String),
    ListFunctionEventInvokeConfigs(String),
    CreateEventSourceMapping,
    ListEventSourceMappings,
    GetEventSourceMapping(String),
    UpdateEventSourceMapping(String),
    DeleteEventSourceMapping(String),
    TagResource(String),
    UntagResource(String),
    ListTags(String),
}

impl RouteMatch {
    /// Coarse plane/freshness family for this matched Lambda operation.
    pub(super) const fn plane_kind(&self) -> RoutePlaneKind {
        match self {
            Self::Invoke(_) => RoutePlaneKind::Invoke,
            Self::ListInvocations
            | Self::GetInvocation
            | Self::ListDeadLetters
            | Self::ListFunctions
            | Self::GetFunction(_)
            | Self::GetFunctionConfiguration(_)
            | Self::ListVersionsByFunction(_)
            | Self::ListAliases(_)
            | Self::GetAlias { .. }
            | Self::GetPolicy(_)
            | Self::GetFunctionEventInvokeConfig(_)
            | Self::ListFunctionEventInvokeConfigs(_)
            | Self::ListEventSourceMappings
            | Self::GetEventSourceMapping(_)
            | Self::ListTags(_) => RoutePlaneKind::ControlRead,
            Self::RedriveDeadLetters
            | Self::CreateFunction
            | Self::DeleteFunction(_)
            | Self::UpdateFunctionConfiguration(_)
            | Self::UpdateFunctionCode(_)
            | Self::PublishVersion(_)
            | Self::CreateAlias(_)
            | Self::UpdateAlias { .. }
            | Self::DeleteAlias { .. }
            | Self::AddPermission(_)
            | Self::RemovePermission { .. }
            | Self::PutFunctionEventInvokeConfig(_)
            | Self::UpdateFunctionEventInvokeConfig(_)
            | Self::DeleteFunctionEventInvokeConfig(_)
            | Self::CreateEventSourceMapping
            | Self::UpdateEventSourceMapping(_)
            | Self::DeleteEventSourceMapping(_)
            | Self::TagResource(_)
            | Self::UntagResource(_) => RoutePlaneKind::ControlWrite,
        }
    }
}

/// Match a Lambda HTTP request against the canonical method+segment route table.
pub(super) fn match_route(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> FunctionResult<RouteMatch> {
    let path = normalize_path(path);
    if let Some(target) = header_str(headers, &X_AMZ_TARGET)?
        && let Some(op) = target.strip_prefix(GAMJA_FUNCTION_TARGET_PREFIX)
    {
        if *method != Method::POST {
            return Err(FunctionError::ResourceNotFound(
                "GamjaFunction target operations require HTTP POST".into(),
            ));
        }
        if !path.is_empty() {
            return Err(FunctionError::ResourceNotFound(
                "GamjaFunction target operations require root path '/'".into(),
            ));
        }
        return match op {
            "ListInvocations" => Ok(RouteMatch::ListInvocations),
            "GetInvocation" => Ok(RouteMatch::GetInvocation),
            "ListDeadLetters" => Ok(RouteMatch::ListDeadLetters),
            "RedriveDeadLetters" => Ok(RouteMatch::RedriveDeadLetters),
            _ => Err(FunctionError::ResourceNotFound(format!(
                "Unknown GamjaFunction API operation '{op}'"
            ))),
        };
    }

    if let Some(segments) = decode_segments(path, FUNCTIONS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("POST", []) => Ok(RouteMatch::CreateFunction),
            ("GET", []) => Ok(RouteMatch::ListFunctions),
            ("GET", [name]) => Ok(RouteMatch::GetFunction((*name).to_owned())),
            ("DELETE", [name]) => Ok(RouteMatch::DeleteFunction((*name).to_owned())),
            ("GET", [name, "configuration"]) => {
                Ok(RouteMatch::GetFunctionConfiguration((*name).to_owned()))
            }
            ("PUT", [name, "configuration"]) => {
                Ok(RouteMatch::UpdateFunctionConfiguration((*name).to_owned()))
            }
            ("PUT", [name, "code"]) => Ok(RouteMatch::UpdateFunctionCode((*name).to_owned())),
            ("POST", [name, "versions"]) => Ok(RouteMatch::PublishVersion((*name).to_owned())),
            ("GET", [name, "versions"]) => {
                Ok(RouteMatch::ListVersionsByFunction((*name).to_owned()))
            }
            ("POST", [name, "invocations"]) => Ok(RouteMatch::Invoke((*name).to_owned())),
            ("POST", [name, "aliases"]) => Ok(RouteMatch::CreateAlias((*name).to_owned())),
            ("GET", [name, "aliases"]) => Ok(RouteMatch::ListAliases((*name).to_owned())),
            ("GET", [name, "aliases", alias]) => Ok(RouteMatch::GetAlias {
                name: (*name).to_owned(),
                alias: (*alias).to_owned(),
            }),
            ("PUT", [name, "aliases", alias]) => Ok(RouteMatch::UpdateAlias {
                name: (*name).to_owned(),
                alias: (*alias).to_owned(),
            }),
            ("DELETE", [name, "aliases", alias]) => Ok(RouteMatch::DeleteAlias {
                name: (*name).to_owned(),
                alias: (*alias).to_owned(),
            }),
            ("POST", [name, "policy"]) => Ok(RouteMatch::AddPermission((*name).to_owned())),
            ("GET", [name, "policy"]) => Ok(RouteMatch::GetPolicy((*name).to_owned())),
            ("DELETE", [name, "policy", statement_id]) => Ok(RouteMatch::RemovePermission {
                name: (*name).to_owned(),
                statement_id: (*statement_id).to_owned(),
            }),
            _ => Err(unknown_operation()),
        };
    }

    if let Some(segments) = decode_segments(path, EVENT_INVOKE_FUNCTIONS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("PUT", [name, "event-invoke-config"]) => {
                Ok(RouteMatch::PutFunctionEventInvokeConfig((*name).to_owned()))
            }
            ("GET", [name, "event-invoke-config"]) => {
                Ok(RouteMatch::GetFunctionEventInvokeConfig((*name).to_owned()))
            }
            ("POST", [name, "event-invoke-config"]) => Ok(
                RouteMatch::UpdateFunctionEventInvokeConfig((*name).to_owned()),
            ),
            ("DELETE", [name, "event-invoke-config"]) => Ok(
                RouteMatch::DeleteFunctionEventInvokeConfig((*name).to_owned()),
            ),
            ("GET", [name, "event-invoke-config", "list"]) => Ok(
                RouteMatch::ListFunctionEventInvokeConfigs((*name).to_owned()),
            ),
            _ => Err(unknown_operation()),
        };
    }

    if let Some(segments) = decode_segments(path, EVENT_SOURCE_MAPPINGS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("POST", []) => Ok(RouteMatch::CreateEventSourceMapping),
            ("GET", []) => Ok(RouteMatch::ListEventSourceMappings),
            ("GET", [uuid]) => Ok(RouteMatch::GetEventSourceMapping((*uuid).to_owned())),
            ("PUT", [uuid]) => Ok(RouteMatch::UpdateEventSourceMapping((*uuid).to_owned())),
            ("DELETE", [uuid]) => Ok(RouteMatch::DeleteEventSourceMapping((*uuid).to_owned())),
            _ => Err(unknown_operation()),
        };
    }

    if let Some(segments) = decode_segments(path, TAGS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("POST", [arn]) => Ok(RouteMatch::TagResource((*arn).to_owned())),
            ("DELETE", [arn]) => Ok(RouteMatch::UntagResource((*arn).to_owned())),
            ("GET", [arn]) => Ok(RouteMatch::ListTags((*arn).to_owned())),
            _ => Err(unknown_operation()),
        };
    }

    Err(unknown_operation())
}

/// Classify a Lambda HTTP request into its plane/freshness family using the router's canonical
/// method+segment route table.
#[must_use]
pub fn classify_route_plane(method: &Method, path: &str, headers: &HeaderMap) -> RoutePlaneKind {
    match_route(method, path, headers)
        .map(|matched| matched.plane_kind())
        .unwrap_or(RoutePlaneKind::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn bare_and_unknown_routes_classify_as_unknown() {
        let empty = HeaderMap::new();
        for (method, path) in [
            (Method::POST, "/2019-09-25/functions"),
            (Method::PUT, "/2019-09-25/functions"),
            (Method::DELETE, "/2019-09-25/functions"),
            (Method::GET, "/2019-09-25/functions"),
            (Method::POST, "/2019-09-25/functions/my-fn"),
            (Method::POST, "/2017-03-31/tags"),
            (Method::PUT, "/2017-03-31/tags"),
            (Method::DELETE, "/2017-03-31/tags"),
            (Method::GET, "/2017-03-31/tags"),
            (
                Method::PUT,
                "/2017-03-31/tags/arn:aws:lambda:us-east-1:root:function:my-fn",
            ),
            (Method::POST, "/2015-03-31/functions/my-fn"),
            (Method::PUT, "/2015-03-31/functions"),
            (Method::DELETE, "/2015-03-31/functions/my-fn/invocations"),
            (Method::PUT, "/2015-03-31/event-source-mappings"),
            (Method::DELETE, "/2015-03-31/event-source-mappings"),
            (Method::POST, "/2015-03-31/event-source-mappings/uuid-1"),
        ] {
            assert_eq!(
                classify_route_plane(&method, path, &empty),
                RoutePlaneKind::Unknown,
                "{method} {path} must classify as Unknown"
            );
        }

        let mut bogus_target = HeaderMap::new();
        bogus_target.insert(
            X_AMZ_TARGET,
            HeaderValue::from_static("GamjaFunction_20260101.BogusOp"),
        );
        assert_eq!(
            classify_route_plane(&Method::POST, "/", &bogus_target),
            RoutePlaneKind::Unknown
        );

        let mut list_dlq = HeaderMap::new();
        list_dlq.insert(
            X_AMZ_TARGET,
            HeaderValue::from_static("GamjaFunction_20260101.ListDeadLetters"),
        );
        assert_eq!(
            classify_route_plane(&Method::POST, "/", &list_dlq),
            RoutePlaneKind::ControlRead
        );
        assert_eq!(
            classify_route_plane(&Method::GET, "/", &list_dlq),
            RoutePlaneKind::Unknown
        );

        let mut redrive_dlq = HeaderMap::new();
        redrive_dlq.insert(
            X_AMZ_TARGET,
            HeaderValue::from_static("GamjaFunction_20260101.RedriveDeadLetters"),
        );
        assert_eq!(
            classify_route_plane(&Method::POST, "/", &redrive_dlq),
            RoutePlaneKind::ControlWrite
        );
    }
}
