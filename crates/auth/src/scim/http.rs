use super::{SCIM_SCHEMA_GROUP, SCIM_SCHEMA_LIST, SCIM_SCHEMA_USER};
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use model::{Error, Result};
use serde::Serialize;

pub(super) fn service_provider_config() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": 128 },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Bearer token authentication for SCIM 2.0 provisioning"
            }]
        }),
    )
}

pub(super) fn resource_types() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": 2,
            "Resources": [
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "User",
                    "name": "User",
                    "endpoint": "/Users",
                    "schema": SCIM_SCHEMA_USER
                },
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "Group",
                    "name": "Group",
                    "endpoint": "/Groups",
                    "schema": SCIM_SCHEMA_GROUP
                }
            ]
        }),
    )
}

pub(super) fn schemas() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": 2,
            "Resources": [
                { "id": SCIM_SCHEMA_USER, "name": "User" },
                { "id": SCIM_SCHEMA_GROUP, "name": "Group" }
            ]
        }),
    )
}

pub(super) fn parse_scim_eq_filter(filter: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = filter.split_once(" eq ")?;
    let val = rhs.trim().strip_prefix('"')?.strip_suffix('"')?;
    Some((lhs.trim(), val))
}

pub(super) fn validate_scim_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::InvalidArgument("invalid SCIM resource id"));
    }
    Ok(())
}

pub(super) fn validate_scim_text(value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid SCIM string field"));
    }
    Ok(())
}

pub(super) fn scim_empty(status: u16) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::new()))
        .unwrap()
}

pub(super) fn scim_json(status: u16, value: &impl Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_string(value).map_err(|e| Error::Backend(Box::new(e)))?;
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/scim+json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::copy_from_slice(encoded.as_bytes())))
        .unwrap())
}

pub(super) fn scim_error(
    status: u16,
    scim_type: &str,
    detail: &str,
) -> Result<Response<Full<Bytes>>> {
    scim_json(
        status,
        &serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "scimType": scim_type,
            "detail": detail,
            "status": status.to_string(),
        }),
    )
}
