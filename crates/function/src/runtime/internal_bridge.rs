use crate::{
    FunctionError, FunctionResult,
    ports::{InternalCallRequest, InternalCallResponse, InternalPlatformBridge, InternalService},
};
use async_trait::async_trait;
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::headers::amz;
use http::{
    HeaderMap, HeaderName, HeaderValue,
    header::{AUTHORIZATION, HOST},
};
use std::sync::Arc;
use transport::http_client::{HttpClient, HttpRequest, ParsedUrl, parse_http_url};

/// Outbound transport for one internal gateway origin: sends the already SigV4-signed request
/// and returns the bounded response. The gateway binary composes the concrete transport
/// (cluster mTLS for mTLS listeners, [`HttpClient`] for plaintext in-cluster listeners).
#[async_trait]
pub trait InternalGatewayTransport: Send + Sync {
    async fn send(&self, req: HttpRequest) -> FunctionResult<InternalCallResponse>;
}

#[async_trait]
impl InternalGatewayTransport for HttpClient {
    async fn send(&self, req: HttpRequest) -> FunctionResult<InternalCallResponse> {
        let response = HttpClient::send(self, req)
            .await
            .map_err(|e| FunctionError::Service(format!("internal gateway request failed: {e}")))?;
        Ok(InternalCallResponse {
            status: response.status,
            headers: response.headers,
            body: response.body,
        })
    }
}

/// One configured internal gateway: its HTTP(S) origin and the transport that reaches it.
pub struct InternalGatewayEndpoint {
    pub origin: String,
    pub transport: Arc<dyn InternalGatewayTransport>,
}

impl InternalGatewayEndpoint {
    pub fn new(origin: impl Into<String>, transport: Arc<dyn InternalGatewayTransport>) -> Self {
        Self {
            origin: origin.into(),
            transport,
        }
    }
}

struct Route {
    target: ParsedUrl,
    transport: Arc<dyn InternalGatewayTransport>,
}

pub struct HttpInternalPlatformBridge {
    region: String,
    s3: Option<Route>,
    sqs: Option<Route>,
    table: Option<Route>,
    max_response_bytes: usize,
}

impl HttpInternalPlatformBridge {
    pub fn new(
        region: String,
        s3: Option<InternalGatewayEndpoint>,
        sqs: Option<InternalGatewayEndpoint>,
        table: Option<InternalGatewayEndpoint>,
        max_response_bytes: usize,
    ) -> FunctionResult<Self> {
        if max_response_bytes == 0 {
            return Err(FunctionError::invalid(
                "internal gateway response limit must be positive",
            ));
        }
        Ok(Self {
            region,
            s3: route(s3)?,
            sqs: route(sqs)?,
            table: route(table)?,
            max_response_bytes,
        })
    }

    fn endpoint(&self, service: InternalService) -> FunctionResult<&Route> {
        match service {
            InternalService::S3 => &self.s3,
            InternalService::Sqs => &self.sqs,
            InternalService::Table => &self.table,
        }
        .as_ref()
        .ok_or_else(|| {
            FunctionError::invalid(format!(
                "internal gateway {} is not configured",
                service.signing_name()
            ))
        })
    }
}

fn route(endpoint: Option<InternalGatewayEndpoint>) -> FunctionResult<Option<Route>> {
    endpoint
        .map(|e| {
            Ok(Route {
                target: parse_internal_endpoint(&e.origin)?,
                transport: e.transport,
            })
        })
        .transpose()
}

pub fn parse_internal_endpoint(url: &str) -> FunctionResult<ParsedUrl> {
    let endpoint = parse_http_url(url).map_err(|e| FunctionError::invalid(e.to_string()))?;
    if endpoint.path_and_query != "/" {
        return Err(FunctionError::invalid(
            "internal gateway endpoint must be an HTTP origin",
        ));
    }
    Ok(endpoint)
}

/// The caller supplies only an HTTP origin-form target. Validate both in the V8 host
/// (before calling arbitrary port implementations) and at the concrete bridge boundary.
pub(super) fn validate_target(path: &str, query: &str) -> FunctionResult<()> {
    let invalid = || FunctionError::invalid("invalid internal gateway path or query");
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains([':', '?'])
        || [path, query].iter().any(|s| {
            s.contains(['\\', '#']) || s.chars().any(|c| c.is_whitespace() || c.is_control())
        })
    {
        return Err(invalid());
    }
    let decoded = model::encoding::percent_decode_utf8_rejecting_encoded(path, path.len(), b"/\\")
        .map_err(|_| invalid())?;
    if decoded.contains([':', '\\'])
        || decoded.chars().any(char::is_control)
        || decoded.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err(invalid());
    }
    Ok(())
}

fn sanitize(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| v.trim().parse::<HeaderName>().ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    let forbidden: Vec<_> = headers
        .keys()
        .filter(|name| {
            matches!(
                name.as_str(),
                "host"
                    | "authorization"
                    | "connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "keep-alive"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "expect"
                    | "forwarded"
                    | "x-real-ip"
                    | amz::DATE
                    | amz::SECURITY_TOKEN
                    | amz::CONTENT_SHA256
            ) || name.as_str().starts_with("proxy-")
                || name.as_str().starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for name in forbidden {
        headers.remove(name);
    }
}

#[async_trait]
impl InternalPlatformBridge for HttpInternalPlatformBridge {
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        validate_target(&req.path, &req.query)?;
        let route = self.endpoint(req.service)?;
        let target = &route.target;
        if req.timeout.is_zero() {
            return Err(FunctionError::invalid("internal gateway deadline elapsed"));
        }
        let mut url = format!("{}{}", target.origin, req.path);
        if !req.query.is_empty() {
            url.push('?');
            url.push_str(&req.query);
        }
        let mut headers = req.headers;
        sanitize(&mut headers);
        let date = model::time::format_amz_date(model::time::now_secs());
        let hash = sha256_hex(&req.body);
        let owned = [
            (HOST.as_str(), target.authority.as_str()),
            (amz::DATE, date.as_str()),
            (amz::SECURITY_TOKEN, req.credentials.session_token.as_str()),
            (amz::CONTENT_SHA256, hash.as_str()),
        ];
        let signature = sign_v4(
            SigV4Credentials {
                access_key: &req.credentials.access_key_id,
                secret_key: req.credentials.secret_access_key.expose_secret(),
                region: &self.region,
                service: req.service.signing_name(),
            },
            req.method.as_str(),
            &req.path,
            &req.query,
            &owned,
            &date,
            &hash,
        );
        for (name, value) in owned
            .into_iter()
            .chain([(AUTHORIZATION.as_str(), signature.as_str())])
        {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).map_err(|_| {
                    FunctionError::Service("invalid internal signing header".into())
                })?,
            );
        }
        route
            .transport
            .send(HttpRequest {
                method: req.method,
                url,
                headers,
                body: req.body,
                timeout: Some(req.timeout),
                max_response_bytes: Some(self.max_response_bytes),
            })
            .await
    }
}
