use super::{bundle::Bundle, internal_bridge::validate_target};
use crate::ports::{
    InternalCallRequest, InternalCallResponse, InternalPlatformBridge, InternalService,
};
use auth::TemporaryCredentials;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde_json::json;
use std::{
    cell::RefCell,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Handle;
use transport::http_client::{HttpRequest, SafeEgressClient};
use v8::{FunctionCallbackArguments as Args, Local, PinScope, ReturnValue, Value};

const LOG_BYTES: usize = 64 << 10;
const MAX_HEADER_JSON_BYTES: usize = 64 << 10;
const MAX_URL_BYTES: usize = 16 << 10;

pub(super) struct Host {
    pub(super) bundle: Bundle,
    pub(super) bridge: Arc<dyn InternalPlatformBridge>,
    pub(super) credentials: Arc<TemporaryCredentials>,
    pub(super) egress: Option<SafeEgressClient>,
    pub(super) executor: Handle,
    pub(super) deadline: Instant,
    pub(super) max_body_bytes: usize,
    pub(super) max_response_bytes: usize,
    pub(super) logs: Option<RefCell<String>>,
}

pub(super) fn bindings<'s>(scope: &mut PinScope<'s, '_>) -> Option<Local<'s, v8::Object>> {
    let bindings = v8::Object::new(scope);
    for (name, function) in [
        ("resolve", v8::Function::new(scope, resolve)?),
        ("log", v8::Function::new(scope, log)?),
        ("remaining", v8::Function::new(scope, remaining)?),
        ("external", v8::Function::new(scope, external)?),
        ("internal", v8::Function::new(scope, internal)?),
        ("encode", v8::Function::new(scope, encode)?),
        ("decode", v8::Function::new(scope, decode)?),
        ("url", v8::Function::new(scope, parse_url)?),
        ("form", v8::Function::new(scope, form)?),
    ] {
        set(scope, bindings, name, function.into())?;
    }
    Some(bindings)
}

fn set<'s>(
    scope: &mut PinScope<'s, '_>,
    obj: Local<'s, v8::Object>,
    key: &str,
    value: Local<'s, Value>,
) -> Option<()> {
    let key = v8::String::new(scope, key)?;
    obj.create_data_property(scope, key.into(), value)?
        .then_some(())
}

fn string(scope: &mut PinScope, arg: Local<Value>, max: usize) -> Result<String, &'static str> {
    let value = Local::<v8::String>::try_from(arg).map_err(|_| "expected a string")?;
    if value.utf8_length(scope) > max {
        return Err("string exceeds byte limit");
    }
    Ok(value.to_rust_string_lossy(scope))
}

fn fail(scope: &mut PinScope, message: &str) {
    if let Some(message) = v8::String::new(scope, message) {
        let error = v8::Exception::error(scope, message);
        scope.throw_exception(error);
    }
}

fn resolve(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    let (Ok(path), Ok(parent)) = (
        string(scope, args.get(0), MAX_URL_BYTES),
        string(scope, args.get(1), MAX_URL_BYTES),
    ) else {
        return fail(scope, "invalid bundle module specifier");
    };
    let Some(host) = scope.get_slot::<Rc<Host>>().cloned() else {
        return;
    };
    let found = if parent.is_empty() {
        host.bundle.resolve(&path)
    } else {
        host.bundle.relative(&parent, &path)
    };
    let Some((name, code)) = found else {
        return fail(scope, "module not found in the ZIP bundle");
    };
    let Some(name) = v8::String::new(scope, name) else {
        return;
    };
    let Some(code) = v8::String::new(scope, code) else {
        return;
    };
    out.set(v8::Array::new_with_elements(scope, &[name.into(), code.into()]).into());
}

fn log(scope: &mut PinScope, args: Args, _: ReturnValue) {
    let Ok(line) = string(scope, args.get(0), LOG_BYTES * 4) else {
        return;
    };
    let Some(logs) = scope
        .get_slot::<Rc<Host>>()
        .and_then(|host| host.logs.as_ref())
    else {
        return;
    };
    let mut logs = logs.borrow_mut();
    let line = model::text::truncate_utf8(&line, LOG_BYTES - 1);
    let remove = (logs.len() + line.len() + 1).saturating_sub(LOG_BYTES);
    if remove > 0 {
        let boundary = logs.ceil_char_boundary(remove);
        logs.drain(..boundary);
    }
    logs.push_str(line);
    logs.push('\n');
}

fn remaining(scope: &mut PinScope, _: Args, mut out: ReturnValue) {
    if let Some(host) = scope.get_slot::<Rc<Host>>() {
        out.set_double(
            host.deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as f64,
        );
    }
}

fn input_bytes(value: Local<Value>, max: usize) -> Result<Vec<u8>, &'static str> {
    let view =
        Local::<v8::ArrayBufferView>::try_from(value).map_err(|_| "expected a typed array")?;
    let len = view.byte_length();
    if len > max {
        return Err("body exceeds byte limit");
    }
    let mut bytes = vec![0; len];
    if view.copy_contents(&mut bytes) != len {
        return Err("invalid typed array");
    }
    Ok(bytes)
}

fn byte_view<'s>(scope: &mut PinScope<'s, '_>, bytes: &[u8]) -> Option<Local<'s, v8::Uint8Array>> {
    let buffer = v8::ArrayBuffer::maybe_new(scope, bytes.len())?;
    for (target, &source) in buffer.get_backing_store().iter().zip(bytes) {
        target.set(source);
    }
    v8::Uint8Array::new(scope, buffer, 0, bytes.len())
}

fn encode(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    let limit = scope
        .get_slot::<Rc<Host>>()
        .map_or(0, |host| host.max_body_bytes);
    let value = match string(scope, args.get(0), limit) {
        Ok(value) => value,
        Err(err) => return fail(scope, err),
    };
    if let Some(bytes) = byte_view(scope, value.as_bytes()) {
        out.set(bytes.into());
    } else {
        fail(scope, "cannot allocate encoded bytes");
    }
}

fn decode(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    let limit = scope
        .get_slot::<Rc<Host>>()
        .map_or(0, |host| host.max_body_bytes.max(host.max_response_bytes));
    let bytes = match input_bytes(args.get(0), limit) {
        Ok(bytes) => bytes,
        Err(err) => return fail(scope, err),
    };
    let decoded = if args.get(1).is_true() {
        match std::str::from_utf8(&bytes) {
            Ok(value) => std::borrow::Cow::Borrowed(value),
            Err(_) => return fail(scope, "invalid UTF-8"),
        }
    } else {
        String::from_utf8_lossy(&bytes)
    };
    let text = if args.get(2).is_true() {
        &decoded
    } else {
        decoded.strip_prefix('\u{feff}').unwrap_or(&decoded)
    };
    if let Some(text) = v8::String::new(scope, text) {
        out.set(text.into());
    }
}

fn return_json(scope: &mut PinScope, out: &mut ReturnValue, value: &impl serde::Serialize) {
    if let Ok(json) = serde_json::to_string(value)
        && let Some(text) = v8::String::new(scope, &json)
    {
        out.set(text.into());
    }
}

fn parse_url(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    use url::quirks;

    let result = (|| {
        let text = string(scope, args.get(0), MAX_URL_BYTES).ok()?;
        if args.get(1).is_undefined() {
            url::Url::parse(&text).ok()
        } else {
            let base = string(scope, args.get(1), MAX_URL_BYTES).ok()?;
            let mut base = url::Url::parse(&base).ok()?;
            if args.get(2).is_undefined() {
                return base.join(&text).ok();
            }
            match string(scope, args.get(2), 16).ok()?.as_str() {
                "href" => quirks::set_href(&mut base, &text).ok()?,
                "protocol" => {
                    let _ = quirks::set_protocol(&mut base, &text);
                }
                "username" => {
                    let _ = quirks::set_username(&mut base, &text);
                }
                "password" => {
                    let _ = quirks::set_password(&mut base, &text);
                }
                "host" => {
                    let _ = quirks::set_host(&mut base, &text);
                }
                "hostname" => {
                    let _ = quirks::set_hostname(&mut base, &text);
                }
                "port" => {
                    let _ = quirks::set_port(&mut base, &text);
                }
                "pathname" => quirks::set_pathname(&mut base, &text),
                "search" => quirks::set_search(&mut base, &text),
                "hash" => quirks::set_hash(&mut base, &text),
                _ => return None,
            }
            Some(base)
        }
    })();
    let Some(url) = result else {
        return fail(scope, "invalid URL");
    };
    return_json(
        scope,
        &mut out,
        &json!({
            "href": quirks::href(&url), "origin": quirks::origin(&url),
            "protocol": quirks::protocol(&url), "pathname": quirks::pathname(&url),
            "username": quirks::username(&url), "password": quirks::password(&url),
            "host": quirks::host(&url), "hostname": quirks::hostname(&url), "port": quirks::port(&url),
            "search": quirks::search(&url), "hash": quirks::hash(&url),
        }),
    );
}

fn form(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    let Ok(input) = string(scope, args.get(0), MAX_HEADER_JSON_BYTES) else {
        return fail(scope, "URLSearchParams input exceeds byte limit");
    };
    if args.get(1).is_true() {
        let Ok(pairs) = serde_json::from_str::<Vec<(String, String)>>(&input) else {
            return fail(scope, "invalid URLSearchParams entries");
        };
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        if let Some(text) = v8::String::new(scope, &encoded) {
            out.set(text.into());
        }
    } else {
        let pairs: Vec<_> = url::form_urlencoded::parse(input.as_bytes()).collect();
        return_json(scope, &mut out, &pairs);
    }
}

struct FetchInput {
    method: Method,
    target: String,
    headers: HeaderMap,
    body: Bytes,
    timeout: Duration,
}

impl FetchInput {
    fn read(scope: &mut PinScope, args: &Args, host: &Host) -> Result<Self, &'static str> {
        let target = string(scope, args.get(0), MAX_URL_BYTES)?;
        let method = string(scope, args.get(1), 64)?
            .parse()
            .map_err(|_| "invalid HTTP method")?;
        if matches!(method, Method::CONNECT | Method::TRACE) || method == "TRACK" {
            return Err("forbidden HTTP method");
        }
        let raw = string(scope, args.get(2), MAX_HEADER_JSON_BYTES)?;
        let pairs: Vec<(String, String)> =
            serde_json::from_str(&raw).map_err(|_| "invalid HTTP headers")?;
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            let name = name
                .parse::<HeaderName>()
                .map_err(|_| "invalid HTTP header name")?;
            let value = value
                .parse::<HeaderValue>()
                .map_err(|_| "invalid HTTP header value")?;
            headers.append(name, value);
        }
        headers.remove(http::header::CONTENT_LENGTH);
        let body = if args.get(3).is_undefined() {
            Bytes::new()
        } else {
            Bytes::from(input_bytes(args.get(3), host.max_body_bytes)?)
        };
        let timeout = host.deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err("invocation deadline elapsed");
        }
        Ok(Self {
            method,
            target,
            headers,
            body,
            timeout,
        })
    }
}

fn external(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    let Some(host) = scope.get_slot::<Rc<Host>>().cloned() else {
        return;
    };
    let Some(client) = &host.egress else {
        return fail(scope, "External egress is disabled");
    };
    let input = match FetchInput::read(scope, &args, &host) {
        Ok(input) => input,
        Err(err) => return fail(scope, err),
    };
    let req = HttpRequest {
        method: input.method,
        url: input.target,
        headers: input.headers,
        body: input.body,
        timeout: None,
        max_response_bytes: Some(host.max_response_bytes),
    };
    match client.send_blocking(req, Some(input.timeout)) {
        Ok(response) => write_response(
            scope,
            &mut out,
            InternalCallResponse {
                status: response.status,
                headers: response.headers,
                body: response.body,
            },
        ),
        Err(err) => fail(scope, &err.to_string()),
    }
}

fn internal(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    let Some(host) = scope.get_slot::<Rc<Host>>().cloned() else {
        return;
    };
    let service = match string(scope, args.get(4), 16).as_deref() {
        Ok("s3") => InternalService::S3,
        Ok("sqs") => InternalService::Sqs,
        Ok("table") => InternalService::Table,
        _ => return fail(scope, "unknown internal gateway service"),
    };
    let input = match FetchInput::read(scope, &args, &host) {
        Ok(input) => input,
        Err(err) => return fail(scope, err),
    };
    let (path, query) = input.target.split_once('?').unwrap_or((&input.target, ""));
    if let Err(err) = validate_target(path, query) {
        return fail(scope, err.detail());
    }
    let request = InternalCallRequest {
        service,
        method: input.method,
        path: path.to_owned(),
        query: query.to_owned(),
        headers: input.headers,
        body: input.body,
        credentials: host.credentials.clone(),
        timeout: input.timeout,
    };
    let result = host.executor.block_on(async {
        tokio::time::timeout_at(host.deadline.into(), host.bridge.call(request)).await
    });
    match result {
        Ok(Ok(response)) if response.body.len() <= host.max_response_bytes => {
            write_response(scope, &mut out, response)
        }
        Ok(Ok(_)) => fail(scope, "internal gateway response exceeds byte limit"),
        Ok(Err(err)) => fail(scope, err.public_message()),
        Err(_) => fail(scope, "internal gateway deadline elapsed"),
    }
}

fn write_response(scope: &mut PinScope, out: &mut ReturnValue, response: InternalCallResponse) {
    let headers: Vec<_> = response
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), String::from_utf8_lossy(value.as_bytes())))
        .collect();
    let Some(header_json) = serde_json::to_string(&headers)
        .ok()
        .and_then(|text| v8::String::new(scope, &text))
    else {
        return;
    };
    let Some(status_text) = v8::String::new(
        scope,
        response.status.canonical_reason().unwrap_or_default(),
    ) else {
        return;
    };
    let status = v8::Integer::new_from_unsigned(scope, response.status.as_u16().into());
    let Some(bytes) = byte_view(scope, &response.body) else {
        return fail(scope, "cannot allocate response body");
    };
    out.set(
        v8::Array::new_with_elements(
            scope,
            &[
                status.into(),
                status_text.into(),
                header_json.into(),
                bytes.into(),
            ],
        )
        .into(),
    );
}
