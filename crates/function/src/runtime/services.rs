//! Trusted side of `fetch` and `gamja.fetchInternal`. Calls may come from a compromised sandbox,
//! so every field is validated here regardless of what the engine already checked.

use super::{
    internal_bridge::validate_target,
    protocol::{HostCall, HostResponse},
};
use crate::ports::{InternalCallRequest, InternalPlatformBridge, InternalService};
use auth::TemporaryCredentials;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Handle;
use transport::http_client::{HttpRequest, SafeEgressClient};

pub(super) const LOG_BYTES: usize = 64 << 10;
pub(super) const MAX_URL_BYTES: usize = 16 << 10;

pub(super) struct HostServices {
    pub(super) bridge: Arc<dyn InternalPlatformBridge>,
    pub(super) credentials: Arc<TemporaryCredentials>,
    pub(super) egress: Option<SafeEgressClient>,
    pub(super) executor: Handle,
    pub(super) deadline: Instant,
    pub(super) max_body_bytes: usize,
    pub(super) max_response_bytes: usize,
}

impl HostServices {
    /// Perform one call. Blocks, so it must run on a blocking thread.
    pub(super) fn call(&self, call: HostCall) -> Result<HostResponse, String> {
        if call.target.len() > MAX_URL_BYTES {
            return Err("string exceeds byte limit".into());
        }
        if call.body.len() > self.max_body_bytes {
            return Err("body exceeds byte limit".into());
        }
        let method: Method = call.method.parse().map_err(|_| "invalid HTTP method")?;
        if matches!(method, Method::CONNECT | Method::TRACE) || method == "TRACK" {
            return Err("forbidden HTTP method".into());
        }
        let headers = header_map(call.headers)?;
        let timeout = self.deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err("invocation deadline elapsed".into());
        }
        let (status, headers, body) = match call.service {
            None => self.external(method, call.target, headers, call.body, timeout)?,
            Some(service) => {
                let service = match service.as_str() {
                    "s3" => InternalService::S3,
                    "sqs" => InternalService::Sqs,
                    "table" => InternalService::Table,
                    _ => return Err("unknown internal gateway service".into()),
                };
                let (path, query) = call.target.split_once('?').unwrap_or((&call.target, ""));
                validate_target(path, query).map_err(|err| err.detail().to_owned())?;
                self.internal(InternalCallRequest {
                    service,
                    method,
                    path: path.to_owned(),
                    query: query.to_owned(),
                    headers,
                    body: call.body,
                    credentials: self.credentials.clone(),
                    timeout,
                })?
            }
        };
        Ok(HostResponse {
            status: status.as_u16(),
            headers: headers
                .iter()
                .map(|(name, value)| {
                    let value = String::from_utf8_lossy(value.as_bytes());
                    (name.as_str().to_owned(), value.into_owned())
                })
                .collect(),
            body,
        })
    }

    fn external(
        &self,
        method: Method,
        url: String,
        headers: HeaderMap,
        body: Bytes,
        timeout: Duration,
    ) -> Result<(StatusCode, HeaderMap, Bytes), String> {
        let client = self.egress.as_ref().ok_or("External egress is disabled")?;
        let request = HttpRequest {
            method,
            url,
            headers,
            body,
            timeout: None,
            max_response_bytes: Some(self.max_response_bytes),
        };
        client
            .send_blocking(request, Some(timeout))
            .map(|response| (response.status, response.headers, response.body))
            .map_err(|err| err.to_string())
    }

    fn internal(
        &self,
        request: InternalCallRequest,
    ) -> Result<(StatusCode, HeaderMap, Bytes), String> {
        let result = self.executor.block_on(async {
            tokio::time::timeout_at(self.deadline.into(), self.bridge.call(request)).await
        });
        match result {
            Ok(Ok(response)) if response.body.len() <= self.max_response_bytes => {
                Ok((response.status, response.headers, response.body))
            }
            Ok(Ok(_)) => Err("internal gateway response exceeds byte limit".into()),
            Ok(Err(err)) => Err(err.public_message().to_owned()),
            Err(_) => Err("internal gateway deadline elapsed".into()),
        }
    }
}

fn header_map(pairs: Vec<(String, String)>) -> Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        let name: HeaderName = name.parse().map_err(|_| "invalid HTTP header name")?;
        let value: HeaderValue = value.parse().map_err(|_| "invalid HTTP header value")?;
        headers
            .try_append(name, value)
            .map_err(|_| "too many HTTP headers")?;
    }
    headers.remove(http::header::CONTENT_LENGTH);
    Ok(headers)
}

/// Append one line, keeping only the last [`LOG_BYTES`].
pub(super) fn append_log(logs: &mut String, line: &str) {
    let line = model::text::truncate_utf8(line, LOG_BYTES - 1);
    let remove = (logs.len() + line.len() + 1).saturating_sub(LOG_BYTES);
    if remove > 0 {
        let boundary = logs.ceil_char_boundary(remove);
        logs.drain(..boundary);
    }
    logs.push_str(line);
    logs.push('\n');
}
