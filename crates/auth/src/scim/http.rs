#[cfg(any(feature = "scim-admin", test))]
use super::{SCIM_SCHEMA_GROUP, SCIM_SCHEMA_LIST, SCIM_SCHEMA_USER};
#[cfg(any(feature = "scim-admin", test))]
use bytes::Bytes;
#[cfg(any(feature = "scim-admin", test))]
use http_body_util::Full;
#[cfg(any(feature = "scim-admin", test))]
use hyper::Response;
use model::{Error, Result};
#[cfg(any(feature = "scim-admin", test))]
use serde::Serialize;

#[cfg(any(feature = "scim-admin", test))]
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

#[cfg(any(feature = "scim-admin", test))]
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

#[cfg(any(feature = "scim-admin", test))]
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

#[cfg(any(feature = "scim-admin", test))]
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
        return Err(Error::InvalidArgument("invalid SCIM resource id".into()));
    }
    Ok(())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn validate_scim_text(value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid SCIM string field".into()));
    }
    Ok(())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn scim_empty(status: u16) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    if let Ok(code) = http::StatusCode::from_u16(status) {
        *response.status_mut() = code;
    }
    let headers = response.headers_mut();
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        http::HeaderValue::from_static("nosniff"),
    );
    response
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn scim_json(status: u16, value: &impl Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_string(value).map_err(Error::backend)?;
    let mut response = Response::new(Full::new(Bytes::copy_from_slice(encoded.as_bytes())));
    if let Ok(code) = http::StatusCode::from_u16(status) {
        *response.status_mut() = code;
    }
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/scim+json; charset=utf-8"),
    );
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        http::HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

#[cfg(any(feature = "scim-admin", test))]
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
