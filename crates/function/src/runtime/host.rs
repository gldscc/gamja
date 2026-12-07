//! Native functions exposed to the bootstrap script.

use super::{
    bundle::Bundle,
    protocol::{HostCall, HostResponse},
    services::{LOG_BYTES, MAX_URL_BYTES},
};
use bytes::Bytes;
use http::StatusCode;
use serde_json::json;
use std::{rc::Rc, time::Instant};
use tokio::runtime::Handle;
use v8::{FunctionCallbackArguments as Args, Local, PinScope, ReturnValue, Value};

const MAX_HEADER_JSON_BYTES: usize = 64 << 10;

/// The engine's only way out of its isolate.
pub(super) trait HostPort {
    /// Perform one network call, blocking until it completes.
    fn call(&self, call: HostCall) -> Result<HostResponse, String>;
    fn log(&self, line: &str);
}

pub(super) struct Host {
    pub(super) bundle: Bundle,
    pub(super) port: Rc<dyn HostPort>,
    pub(super) executor: Handle,
    pub(super) deadline: Instant,
    /// Shared budget for the V8 heap and live array buffer backing stores.
    pub(super) memory_bytes: usize,
    pub(super) max_body_bytes: usize,
    pub(super) max_response_bytes: usize,
    pub(super) capture_logs: bool,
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
    let Some(host) = scope.get_slot::<Rc<Host>>().cloned() else {
        return;
    };
    if host.capture_logs
        && let Ok(line) = string(scope, args.get(0), LOG_BYTES * 4)
    {
        host.port
            .log(model::text::truncate_utf8(&line, LOG_BYTES - 1));
    }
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

/// Whether `bytes` more array buffer memory fits. V8 accounts live backing stores exactly, so
/// garbage is collected before a request that would otherwise fit is refused.
fn reserve(scope: &mut PinScope, bytes: usize) -> bool {
    let limit = scope
        .get_slot::<Rc<Host>>()
        .map_or(0, |host| host.memory_bytes);
    let Some(allowed) = limit.checked_sub(bytes) else {
        return false;
    };
    let fits = |stats: v8::HeapStatistics| {
        stats
            .used_heap_size()
            .saturating_add(stats.external_memory())
            <= allowed
    };
    if fits(scope.get_heap_statistics()) {
        return true;
    }
    scope.low_memory_notification();
    fits(scope.get_heap_statistics())
}

pub(super) fn reserve_bytes(scope: &mut PinScope, args: Args, mut out: ReturnValue) {
    // A float-to-int cast saturates, so oversized requests stay oversized.
    let bytes = args.get(0).number_value(scope).unwrap_or(f64::INFINITY);
    let reserved = reserve(scope, bytes.ceil() as usize);
    out.set_bool(reserved);
}

fn byte_view<'s>(scope: &mut PinScope<'s, '_>, bytes: &[u8]) -> Option<Local<'s, v8::Uint8Array>> {
    if !reserve(scope, bytes.len()) {
        return None;
    }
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

fn external(scope: &mut PinScope, args: Args, out: ReturnValue) {
    fetch(scope, &args, out, None);
}

fn internal(scope: &mut PinScope, args: Args, out: ReturnValue) {
    match string(scope, args.get(4), 16) {
        Ok(service) => fetch(scope, &args, out, Some(service)),
        Err(_) => fail(scope, "unknown internal gateway service"),
    }
}

fn fetch(scope: &mut PinScope, args: &Args, mut out: ReturnValue, service: Option<String>) {
    let Some(host) = scope.get_slot::<Rc<Host>>().cloned() else {
        return;
    };
    let result = host_call(scope, args, host.max_body_bytes, service)
        .map_err(str::to_owned)
        .and_then(|call| host.port.call(call));
    match result {
        Ok(response) => write_response(scope, &mut out, &response),
        Err(err) => fail(scope, &err),
    }
}

/// Only extracts and bounds the arguments; [`super::services`] validates them.
fn host_call(
    scope: &mut PinScope,
    args: &Args,
    max_body_bytes: usize,
    service: Option<String>,
) -> Result<HostCall, &'static str> {
    let target = string(scope, args.get(0), MAX_URL_BYTES)?;
    let method = string(scope, args.get(1), 64)?;
    let headers = string(scope, args.get(2), MAX_HEADER_JSON_BYTES)?;
    let body = if args.get(3).is_undefined() {
        Bytes::new()
    } else {
        Bytes::from(input_bytes(args.get(3), max_body_bytes)?)
    };
    Ok(HostCall {
        service,
        target,
        method,
        headers: serde_json::from_str(&headers).map_err(|_| "invalid HTTP headers")?,
        body,
    })
}

fn write_response(scope: &mut PinScope, out: &mut ReturnValue, response: &HostResponse) {
    let Some(headers) = serde_json::to_string(&response.headers)
        .ok()
        .and_then(|text| v8::String::new(scope, &text))
    else {
        return;
    };
    let reason = StatusCode::from_u16(response.status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or_default();
    let Some(reason) = v8::String::new(scope, reason) else {
        return;
    };
    let status = v8::Integer::new_from_unsigned(scope, response.status.into());
    let Some(body) = byte_view(scope, &response.body) else {
        return fail(scope, "cannot allocate response body");
    };
    let parts = [status.into(), reason.into(), headers.into(), body.into()];
    out.set(v8::Array::new_with_elements(scope, &parts).into());
}
