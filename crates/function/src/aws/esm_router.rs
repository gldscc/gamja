//! Route classification and IAM authorization for `/2015-03-31/event-source-mappings`.

use super::{
    error::{FunctionError, FunctionResult},
    esm_types::{
        CreateEventSourceMappingRequest, UpdateEventSourceMappingRequest, validate_esm_uuid,
        validate_sqs_event_source_arn,
    },
    router::{LambdaRoute, ListPage, RouteAuthorization},
    validation::{FunctionTarget, function_arn, parse_function_target, parse_max_items},
    wire::{LambdaHttpRequest, Query, parse_body},
};
use contracts::{authz::Arn, iam_actions::lambda as action};

pub(super) const EVENT_SOURCE_MAPPINGS_PREFIX: &str = "/2015-03-31/event-source-mappings";

/// Parsed Event Source Mapping route.
pub enum EsmRoute {
    Create {
        source_arn: String,
        target: FunctionTarget,
        request: CreateEventSourceMappingRequest,
    },
    Get(String),
    Update {
        uuid: String,
        target: Option<FunctionTarget>,
        request: UpdateEventSourceMappingRequest,
    },
    Delete(String),
    List(EsmListFilter),
}

impl EsmRoute {
    pub const fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::Create { .. } | Self::Update { .. } | Self::Delete(_)
        )
    }
}

/// Parsed filter & pagination options for `ListEventSourceMappings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsmListFilter {
    pub event_source_arn: Option<String>,
    pub function_target: Option<FunctionTarget>,
    pub page: ListPage<String>,
}

pub(super) fn parse_esm_route(
    req: &LambdaHttpRequest,
    query: &Query,
    region: &str,
    namespace: &str,
    segments: &[String],
) -> FunctionResult<(RouteAuthorization, LambdaRoute)> {
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    match (req.method.as_str(), segs.as_slice()) {
        ("POST", []) => {
            let request: CreateEventSourceMappingRequest = parse_body(&req.body)?;
            let source_arn =
                validate_sqs_event_source_arn(&request.event_source_arn, region, namespace)?;
            let target = parse_function_target(&request.function_name, region, namespace)?;
            let resource_arn = function_arn(
                region,
                namespace,
                &target.name,
                target
                    .qualifier
                    .as_ref()
                    .map(|q| q as &dyn std::fmt::Display),
            )
            .to_gamja_arn();
            Ok((
                RouteAuthorization::new(action::CREATE_EVENT_SOURCE_MAPPING, resource_arn),
                LambdaRoute::EventSourceMapping(EsmRoute::Create {
                    source_arn,
                    target,
                    request,
                }),
            ))
        }
        ("GET", []) => {
            let event_source_arn = match query.get("EventSourceArn")? {
                Some(raw) => Some(validate_sqs_event_source_arn(raw, region, namespace)?),
                None => None,
            };
            let function_target = match query.get("FunctionName")? {
                Some(raw) => Some(parse_function_target(raw, region, namespace)?),
                None => None,
            };
            let marker = match query.get("Marker")? {
                Some(raw) => {
                    validate_esm_uuid(raw)?;
                    Some(raw.to_owned())
                }
                None => None,
            };
            let max_items = parse_max_items(query.get("MaxItems")?)?;
            Ok((
                RouteAuthorization::new(
                    action::LIST_EVENT_SOURCE_MAPPINGS,
                    Arn::function_event_source_mapping(region, namespace, "*").to_gamja_arn(),
                ),
                LambdaRoute::EventSourceMapping(EsmRoute::List(EsmListFilter {
                    event_source_arn,
                    function_target,
                    page: ListPage { marker, max_items },
                })),
            ))
        }
        ("GET", [uuid]) => {
            validate_esm_uuid(uuid)?;
            Ok((
                RouteAuthorization::new(
                    action::GET_EVENT_SOURCE_MAPPING,
                    Arn::function_event_source_mapping(region, namespace, uuid).to_gamja_arn(),
                ),
                LambdaRoute::EventSourceMapping(EsmRoute::Get((*uuid).to_owned())),
            ))
        }
        ("PUT", [uuid]) => {
            validate_esm_uuid(uuid)?;
            let request: UpdateEventSourceMappingRequest = parse_body(&req.body)?;
            let target = match &request.function_name {
                Some(raw) => Some(parse_function_target(raw, region, namespace)?),
                None => None,
            };
            let mut auth = RouteAuthorization::new(
                action::UPDATE_EVENT_SOURCE_MAPPING,
                Arn::function_event_source_mapping(region, namespace, uuid).to_gamja_arn(),
            );
            if let Some(ref t) = target {
                auth.target_function_arn = Some(
                    function_arn(
                        region,
                        namespace,
                        &t.name,
                        t.qualifier.as_ref().map(|q| q as &dyn std::fmt::Display),
                    )
                    .to_gamja_arn(),
                );
            }
            Ok((
                auth,
                LambdaRoute::EventSourceMapping(EsmRoute::Update {
                    uuid: (*uuid).to_owned(),
                    target,
                    request,
                }),
            ))
        }
        ("DELETE", [uuid]) => {
            validate_esm_uuid(uuid)?;
            Ok((
                RouteAuthorization::new(
                    action::DELETE_EVENT_SOURCE_MAPPING,
                    Arn::function_event_source_mapping(region, namespace, uuid).to_gamja_arn(),
                ),
                LambdaRoute::EventSourceMapping(EsmRoute::Delete((*uuid).to_owned())),
            ))
        }
        _ => Err(FunctionError::ResourceNotFound(
            "Unknown Lambda API operation".into(),
        )),
    }
}
