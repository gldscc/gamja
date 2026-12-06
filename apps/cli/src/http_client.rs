//! Thin CLI HTTP/1.1 + SSE client backed by `transport::http_client`.

use contracts::{SecretString, secret::REDACTED};
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{
    fmt,
    io::{BufRead, BufReader},
    sync::OnceLock,
    time::Duration,
};
use transport::http_client::{
    Bytes, HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode, parse_http_url,
};

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn cli_http_client() -> Result<&'static HttpClient> {
    static CLIENT: OnceLock<std::result::Result<HttpClient, String>> = OnceLock::new();
    let res = CLIENT.get_or_init(|| {
        HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            max_response_bytes: MAX_HTTP_BODY_BYTES,
            pool_max_idle_per_host: 0,
            ..HttpClientConfig::default()
        })
        .map_err(|e| e.to_string())
    });
    res.as_ref()
        .map_err(|msg| Error::Backend(std::io::Error::other(msg.clone()).into()))
}

pub fn origin_of(url: &str) -> Result<String> {
    Ok(parse_http_url(url)?.origin)
}

pub fn http_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse> {
    let client = cli_http_client()?;
    let method = Method::from_bytes(method.as_bytes())
        .map_err(|_| Error::InvalidArgument("invalid HTTP method".into()))?;
    let mut req = HttpRequest::new(method, url)
        .body(Bytes::copy_from_slice(body))
        .timeout(timeout)
        .max_response_bytes(MAX_HTTP_BODY_BYTES);
    for &(k, v) in extra_headers {
        req = req.header(k, v)?;
    }
    let resp = client.send_blocking(req)?;
    let headers = resp
        .headers
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    Ok(HttpResponse {
        status: resp.status.as_u16(),
        headers,
        body: resp.body.to_vec(),
    })
}

pub fn http_post_json<T: Serialize>(
    url: &str,
    extra_headers: &[(&str, &str)],
    payload: &T,
    timeout: Duration,
) -> Result<HttpResponse> {
    let bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
    let mut headers = Vec::with_capacity(extra_headers.len() + 1);
    headers.push(("Content-Type", "application/json"));
    headers.extend_from_slice(extra_headers);
    http_request("POST", url, &headers, &bytes, timeout)
}

#[derive(Clone, Default)]
pub struct ConsoleSession {
    pub cookie: Option<String>,
    pub csrf_token: Option<String>,
}

impl fmt::Debug for ConsoleSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsoleSession")
            .field("cookie", &self.cookie.as_ref().map(|_| REDACTED))
            .field("csrf_token", &self.csrf_token.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// Unified HTTP/1.1 CLI session client reusing `transport::http_client::HttpClient`
/// with automatic `Origin`, `Cookie`, `X-CSRF-Token`, and Bearer token injection.
#[derive(Clone)]
pub struct CliSessionClient {
    origin: String,
    session: ConsoleSession,
    bearer_token: Option<SecretString>,
    timeout: Duration,
}

impl fmt::Debug for CliSessionClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliSessionClient")
            .field("origin", &self.origin)
            .field("session", &self.session)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| REDACTED),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Builder for [`CliSessionClient`], normalizing origin URL and performing optional login.
#[derive(Clone)]
pub struct CliSessionClientBuilder {
    base_url: String,
    cookie: Option<String>,
    csrf_token: Option<String>,
    username: Option<String>,
    password: Option<SecretString>,
    bearer_token: Option<SecretString>,
    timeout: Duration,
}

impl fmt::Debug for CliSessionClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliSessionClientBuilder")
            .field("base_url", &self.base_url)
            .field("cookie", &self.cookie.as_ref().map(|_| REDACTED))
            .field("csrf_token", &self.csrf_token.as_ref().map(|_| REDACTED))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| REDACTED),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl CliSessionClientBuilder {
    pub fn cookie(mut self, cookie: Option<String>) -> Self {
        self.cookie = cookie;
        self
    }

    pub fn csrf_token(mut self, csrf: Option<String>) -> Self {
        self.csrf_token = csrf;
        self
    }

    pub fn username(mut self, username: Option<String>) -> Self {
        self.username = username;
        self
    }

    pub fn password(mut self, password: Option<SecretString>) -> Self {
        self.password = password;
        self
    }

    pub fn bearer_token(mut self, token: Option<String>) -> Self {
        self.bearer_token = token.map(SecretString::new);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn build(self) -> Result<CliSessionClient> {
        let origin = origin_of(&self.base_url)?;
        let mut cookie = self.cookie;
        let mut csrf_token = self.csrf_token;
        if cookie.is_none()
            && self.bearer_token.is_none()
            && let (Some(u), Some(p)) = (self.username.as_deref(), self.password.as_ref())
        {
            let sess = console_login(&origin, u, p.expose_secret(), self.timeout)?;
            cookie = sess.cookie;
            if csrf_token.is_none() {
                csrf_token = sess.csrf_token;
            }
        }
        Ok(CliSessionClient {
            origin,
            session: ConsoleSession { cookie, csrf_token },
            bearer_token: self.bearer_token,
            timeout: self.timeout,
        })
    }
}

impl CliSessionClient {
    pub fn builder(base_url: impl Into<String>) -> CliSessionClientBuilder {
        CliSessionClientBuilder {
            base_url: base_url.into(),
            cookie: None,
            csrf_token: None,
            username: None,
            password: None,
            bearer_token: None,
            timeout: Duration::from_secs(15),
        }
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn get(&self, path: &str) -> Result<HttpResponse> {
        self.send_raw("GET", path, &[], false)
    }

    pub fn post_json<T: Serialize>(&self, path: &str, payload: &T) -> Result<HttpResponse> {
        let bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
        self.send_raw("POST", path, &bytes, true)
    }

    pub fn put_json<T: Serialize>(&self, path: &str, payload: &T) -> Result<HttpResponse> {
        let bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
        self.send_raw("PUT", path, &bytes, true)
    }

    fn send_raw(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        json_content_type: bool,
    ) -> Result<HttpResponse> {
        let url = format!("{}{path}", self.origin);
        let auth_hdr = self
            .bearer_token
            .as_ref()
            .map(|t| format!("Bearer {}", t.expose_secret()));
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(5);
        if json_content_type {
            headers.push(("Content-Type", "application/json"));
        }
        if !matches!(method, "GET" | "HEAD") {
            headers.push(("Origin", &self.origin));
        }
        if let Some(auth) = auth_hdr.as_deref() {
            headers.push(("Authorization", auth));
        }
        if let Some(c) = self.session.cookie.as_deref() {
            headers.push(("Cookie", c));
        }
        if let Some(t) = self.session.csrf_token.as_deref() {
            headers.push(("X-CSRF-Token", t));
        }
        http_request(method, &url, &headers, body, self.timeout)
    }
}

pub fn console_login(
    origin: &str,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<ConsoleSession> {
    let clean_origin = origin_of(origin)?;
    let url = format!("{clean_origin}/auth/local/login");
    let resp = http_post_json(
        &url,
        &[("Origin", &clean_origin)],
        &serde_json::json!({
            "username": username,
            "password": password,
        }),
        timeout,
    )?;
    if resp.status != 200 {
        return Err(Error::Unauthorized);
    }
    let cookie = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .and_then(|(_, v)| v.split(';').next().map(str::trim).map(str::to_owned));
    let parsed: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| Error::Corruption("invalid console login JSON".into()))?;
    let csrf_token = parsed
        .get("csrf_token")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(ConsoleSession { cookie, csrf_token })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// Stream Server-Sent Events (`text/event-stream`) from an HTTP/1.1 endpoint.
pub fn stream_sse<F>(
    url: &str,
    extra_headers: &[(&str, &str)],
    read_timeout: Duration,
    max_events: usize,
    mut on_event: F,
) -> Result<usize>
where
    F: FnMut(SseEvent) -> Result<bool>,
{
    let client = cli_http_client()?;
    let mut req = HttpRequest::get(url)
        .header("Accept", "text/event-stream")?
        .header("Cache-Control", "no-cache")?
        .timeout(read_timeout);
    for &(k, v) in extra_headers {
        req = req.header(k, v)?;
    }

    let stream = client.open_blocking_stream(req, read_timeout)?;
    let status = stream.status.as_u16();
    if status != 200 {
        return Err(Error::backend_message(format!(
            "SSE endpoint returned HTTP {status}"
        )));
    }

    let mut reader = BufReader::new(stream);
    let mut count = 0usize;
    let mut cur_id: Option<String> = None;
    let mut cur_event: Option<String> = None;
    let mut cur_data: Vec<String> = Vec::new();
    loop {
        if max_events > 0 && count >= max_events {
            break;
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !cur_data.is_empty() {
                let evt = SseEvent {
                    id: cur_id.take(),
                    event: cur_event.take(),
                    data: cur_data.join("\n"),
                };
                cur_data.clear();
                count += 1;
                if !on_event(evt)? {
                    break;
                }
            }
            continue;
        }
        if trimmed.starts_with(':') {
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("data:") {
            cur_data.push(v.strip_prefix(' ').unwrap_or(v).to_owned());
        } else if let Some(v) = trimmed.strip_prefix("event:") {
            cur_event = Some(v.strip_prefix(' ').unwrap_or(v).to_owned());
        } else if let Some(v) = trimmed.strip_prefix("id:") {
            cur_id = Some(v.strip_prefix(' ').unwrap_or(v).to_owned());
        }
    }
    if !cur_data.is_empty() && (max_events == 0 || count < max_events) {
        let evt = SseEvent {
            id: cur_id,
            event: cur_event,
            data: cur_data.join("\n"),
        };
        let _ = on_event(evt)?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn oversized_response_maps_through_transport_error_authority() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_HTTP_BODY_BYTES + 1
                );
                let _ = stream.write_all(head.as_bytes());
            }
        });
        let err = http_request(
            "GET",
            &format!("http://{addr}/"),
            &[],
            &[],
            Duration::from_secs(5),
        )
        .expect_err("oversized body must be rejected");
        server.join().expect("server thread");
        assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}");
        assert_eq!(
            err.message(),
            Some(format!("HTTP response exceeds {MAX_HTTP_BODY_BYTES} byte limit").as_str())
        );
        Ok(())
    }

    #[test]
    fn cli_session_client_redacts_secrets_and_injects_headers() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                assert!(raw.contains("origin: http://"));
                assert!(raw.contains("cookie: gamja_session=sess-secret"));
                assert!(raw.contains("x-csrf-token: csrf-secret"));
                let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        let client = CliSessionClient::builder(format!("http://{addr}/ignored"))
            .cookie(Some("gamja_session=sess-secret".into()))
            .csrf_token(Some("csrf-secret".into()))
            .bearer_token(Some("bearer-secret".into()))
            .build()?;
        let dbg = format!("{client:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("sess-secret"));
        assert!(!dbg.contains("csrf-secret"));
        assert!(!dbg.contains("bearer-secret"));

        let resp = client.post_json("/test", &serde_json::json!({ "ok": true }))?;
        assert_eq!(resp.status, 200);
        srv.join().expect("server thread");
        Ok(())
    }
}
