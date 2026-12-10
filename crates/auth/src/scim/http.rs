#[cfg(any(feature = "scim-admin", test))]
use super::{SCIM_SCHEMA_GROUP, SCIM_SCHEMA_LIST, SCIM_SCHEMA_USER};
#[cfg(any(feature = "scim-admin", test))]
use crate::http::wire::bytes_response;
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
const SCIM_CONTENT_TYPE: &str = "application/scim+json; charset=utf-8";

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
    bytes_response(status, None, Bytes::new())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn scim_json(status: u16, value: &impl Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_vec(value).map_err(Error::backend)?;
    Ok(bytes_response(
        status,
        Some(SCIM_CONTENT_TYPE),
        Bytes::from(encoded),
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde::ser;

    async fn read_body(response: Response<Full<Bytes>>) -> Bytes {
        response
            .into_body()
            .collect()
            .await
            .expect("collect full body")
            .to_bytes()
    }

    fn assert_security_headers(headers: &http::HeaderMap) {
        assert_eq!(
            headers.get(http::header::CACHE_CONTROL),
            Some(&http::HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            headers.get(http::header::X_CONTENT_TYPE_OPTIONS),
            Some(&http::HeaderValue::from_static("nosniff"))
        );
    }

    #[tokio::test]
    async fn scim_json_preserves_status_mime_security_headers_and_payload() {
        let response = resource_types().expect("resource types response");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(response.headers());

        let body = read_body(response).await;
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("valid SCIM JSON");
        assert_eq!(parsed["schemas"], serde_json::json!([SCIM_SCHEMA_LIST]));
        assert_eq!(parsed["totalResults"], 2);
        assert_eq!(parsed["Resources"].as_array().map(Vec::len), Some(2));
    }

    #[tokio::test]
    async fn scim_error_and_created_statuses_use_scim_mime_and_wire_headers() {
        let created = scim_json(201, &serde_json::json!({ "id": "u-1" })).expect("201 response");
        assert_eq!(created.status(), http::StatusCode::CREATED);
        assert_eq!(
            created.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(created.headers());
        let created_body: serde_json::Value =
            serde_json::from_slice(&read_body(created).await).expect("valid created JSON");
        assert_eq!(created_body["id"], "u-1");

        let err = scim_error(409, "uniqueness", "userName already provisioned")
            .expect("409 SCIM error response");
        assert_eq!(err.status(), http::StatusCode::CONFLICT);
        assert_eq!(
            err.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(err.headers());
        let err_body: serde_json::Value =
            serde_json::from_slice(&read_body(err).await).expect("valid error JSON");
        assert_eq!(err_body["status"], "409");
        assert_eq!(err_body["scimType"], "uniqueness");
        assert_eq!(err_body["detail"], "userName already provisioned");
    }

    #[tokio::test]
    async fn scim_empty_preserves_no_content_without_content_type_header() {
        let response = scim_empty(204);
        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
        assert!(response.headers().get(http::header::CONTENT_TYPE).is_none());
        assert_security_headers(response.headers());
        assert!(read_body(response).await.is_empty());
    }

    #[tokio::test]
    async fn invalid_status_fails_closed_via_wire_bytes_response() {
        let empty = scim_empty(0);
        assert_eq!(empty.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(empty.headers().get(http::header::CONTENT_TYPE).is_none());
        assert_security_headers(empty.headers());
        assert!(read_body(empty).await.is_empty());

        let json_resp = scim_json(1000, &serde_json::json!({ "ok": false })).expect("1000 status");
        assert_eq!(json_resp.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            json_resp.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(json_resp.headers());
    }

    #[test]
    fn scim_json_propagates_serialization_failure() {
        struct FailingSerialize;

        impl Serialize for FailingSerialize {
            fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(ser::Error::custom("intentional serialization failure"))
            }
        }

        let err = scim_json(200, &FailingSerialize).expect_err("serialization error must fail");
        assert!(
            matches!(err, Error::Backend(_)),
            "expected Backend error, got {err:?}"
        );
    }
}
