#![forbid(unsafe_code)]
//! Mode 2 OpenAI-compatible `/v1/embeddings` HTTP/HTTPS client with SSRF guards and
//! `Zeroizing` credential redaction.

use contracts::auto_rag::{EmbedEndpointConfig, validate_embed_endpoint_url};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs},
    process::{Command, Stdio},
    time::Duration,
};
use table::auto_rag::ChunkEmbedder;
use zeroize::Zeroizing;

const MAX_EMBED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_EMBED_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Serialize)]
struct OpenAiEmbedRequest<'a> {
    model: &'a str,
    input: &'a [&'a str],
    dimensions: usize,
}

#[derive(Deserialize)]
struct OpenAiEmbedResponse {
    data: Vec<OpenAiEmbedItem>,
}

#[derive(Deserialize)]
struct OpenAiEmbedItem {
    #[serde(default)]
    index: Option<usize>,
    embedding: Vec<f32>,
}

static TEMP_BODY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct TempBodyFile {
    path: std::path::PathBuf,
}

impl TempBodyFile {
    fn create(body: &[u8]) -> Result<Self> {
        let seq = TEMP_BODY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("gamja-embed-{}-{seq}.json", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.write_all(body)?;
        file.flush()?;
        Ok(Self { path })
    }
}

impl Drop for TempBodyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone)]
struct ParsedEndpoint {
    is_https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

/// SSRF-guarded OpenAI-compatible `/v1/embeddings` client implementing [`ChunkEmbedder`].
#[derive(Clone)]
pub struct HttpChunkEmbedder {
    endpoint_url: String,
    model: String,
    api_key: Option<Zeroizing<String>>,
    dimensions: usize,
    allow_local_loopback: bool,
    timeout: Duration,
}

impl HttpChunkEmbedder {
    /// Validate `config` via [`EmbedEndpointConfig::validate`] and construct an embedder.
    pub fn new(config: &EmbedEndpointConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            endpoint_url: config.endpoint_url.clone(),
            model: config.model.clone(),
            api_key: config.api_key.as_ref().map(|k| Zeroizing::new(k.clone())),
            dimensions: config.dimensions,
            allow_local_loopback: config.allow_local_loopback,
            timeout: DEFAULT_EMBED_TIMEOUT,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        self
    }

    fn scrub_secret(&self, msg: String) -> String {
        match &self.api_key {
            Some(secret) if !secret.is_empty() => msg.replace(secret.as_str(), "[REDACTED]"),
            _ => msg,
        }
    }

    fn post_json(&self, parsed: &ParsedEndpoint, addr: SocketAddr, body: &[u8]) -> Result<Vec<u8>> {
        if parsed.is_https {
            self.post_https_pinned(parsed, addr, body)
        } else {
            self.post_http_tcp(parsed, addr, body)
        }
    }

    fn post_http_tcp(
        &self,
        parsed: &ParsedEndpoint,
        addr: SocketAddr,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout).map_err(|e| {
            Error::Backend(
                self.scrub_secret(format!("embed connect failed: {e}"))
                    .into(),
            )
        })?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut head = Zeroizing::new(format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            parsed.path_and_query,
            parsed.host_header,
            body.len(),
        ));
        if let Some(token) = &self.api_key {
            head.push_str("Authorization: Bearer ");
            head.push_str(token.as_str());
            head.push_str("\r\n");
        }
        head.push_str("\r\n");

        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .and_then(|()| stream.flush())
            .map_err(|e| {
                Error::Backend(self.scrub_secret(format!("embed write failed: {e}")).into())
            })?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        let mut parsed_resp = None;
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > MAX_EMBED_RESPONSE_BYTES {
                        return Err(Error::ResourceExhausted(
                            "embedding response exceeded 16 MiB cap".into(),
                        ));
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(resp) = try_parse_complete_http_response(&raw)? {
                        parsed_resp = Some(resp);
                        break;
                    }
                }
                Err(e) => {
                    return Err(Error::Backend(
                        self.scrub_secret(format!("embed read failed: {e}")).into(),
                    ));
                }
            }
        }

        let (status, resp_body) = match parsed_resp {
            Some(resp) => resp,
            None => parse_http_response(&raw)?,
        };
        if !(200..300).contains(&status) {
            let preview = String::from_utf8_lossy(&resp_body[..resp_body.len().min(256)]);
            return Err(Error::Backend(
                self.scrub_secret(format!("embed endpoint returned HTTP {status}: {preview}"))
                    .into(),
            ));
        }
        Ok(resp_body)
    }

    fn post_https_pinned(
        &self,
        parsed: &ParsedEndpoint,
        addr: SocketAddr,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let body_file = TempBodyFile::create(body)?;

        let timeout_secs = self.timeout.as_secs().max(1);
        let resolve_host = parsed.host.trim_matches(|c| c == '[' || c == ']');
        let resolve_arg = format!("{resolve_host}:{}:{}", parsed.port, addr.ip());

        let mut cfg = Zeroizing::new(format!(
            "url = \"{}\"\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\nheader = \"Accept: application/json\"\n",
            self.endpoint_url
        ));
        if let Some(token) = &self.api_key {
            cfg.push_str("header = \"Authorization: Bearer ");
            cfg.push_str(token.as_str());
            cfg.push_str("\"\n");
        }

        let mut child = Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--proto",
                "=https",
                "--max-redirs",
                "0",
                "--connect-timeout",
                &timeout_secs.to_string(),
                "--max-time",
                &(timeout_secs * 2).to_string(),
                "--resolve",
                &resolve_arg,
                "--write-out",
                "\n%{http_code}",
                "--data-binary",
                &format!("@{}", body_file.path.display()),
                "--config",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                Error::Backend(
                    self.scrub_secret(format!("HTTPS embedder spawn failed: {e}"))
                        .into(),
                )
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(cfg.as_bytes()).map_err(|e| {
                Error::Backend(
                    self.scrub_secret(format!("HTTPS embedder stdin failed: {e}"))
                        .into(),
                )
            })?;
        }
        let output = child.wait_with_output().map_err(|e| {
            Error::Backend(
                self.scrub_secret(format!("HTTPS embedder wait failed: {e}"))
                    .into(),
            )
        })?;
        if !output.status.success() {
            let err_txt = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Backend(
                self.scrub_secret(format!("HTTPS embed request failed: {}", err_txt.trim()))
                    .into(),
            ));
        }
        if output.stdout.len() > MAX_EMBED_RESPONSE_BYTES {
            return Err(Error::ResourceExhausted(
                "embedding response exceeded 16 MiB cap".into(),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let Some((body_part, code_part)) = stdout.rsplit_once('\n') else {
            return Err(Error::Backend("malformed HTTPS embedder output".into()));
        };
        let status: u16 = code_part
            .trim()
            .parse()
            .map_err(|_| Error::Backend("invalid HTTP status from HTTPS embedder".into()))?;
        if !(200..300).contains(&status) {
            let preview = &body_part[..body_part.len().min(256)];
            return Err(Error::Backend(
                self.scrub_secret(format!("embed endpoint returned HTTP {status}: {preview}"))
                    .into(),
            ));
        }
        Ok(body_part.as_bytes().to_vec())
    }
}

impl fmt::Debug for HttpChunkEmbedder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpChunkEmbedder")
            .field("endpoint_url", &self.endpoint_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("dimensions", &self.dimensions)
            .field("allow_local_loopback", &self.allow_local_loopback)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ChunkEmbedder for HttpChunkEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        validate_embed_endpoint_url(&self.endpoint_url, self.allow_local_loopback)?;
        let parsed = parse_endpoint_url(&self.endpoint_url)?;
        let addr = resolve_and_verify_ssrf(&parsed, self.allow_local_loopback)?;
        let req_bytes = serde_json::to_vec(&OpenAiEmbedRequest {
            model: &self.model,
            input: texts,
            dimensions: self.dimensions,
        })
        .map_err(|e| Error::Backend(Box::new(e)))?;

        let resp_bytes = self.post_json(&parsed, addr, &req_bytes)?;
        let decoded: OpenAiEmbedResponse = serde_json::from_slice(&resp_bytes).map_err(|e| {
            Error::Backend(self.scrub_secret(format!("invalid embed JSON: {e}")).into())
        })?;
        if decoded.data.len() != texts.len() {
            return Err(Error::Backend(
                "embedding server returned mismatched vector count".into(),
            ));
        }

        let mut ordered: Vec<Option<Vec<f32>>> = vec![None; texts.len()];
        for (pos, item) in decoded.data.into_iter().enumerate() {
            let slot = item.index.unwrap_or(pos);
            if slot >= texts.len() || ordered[slot].is_some() {
                return Err(Error::InvalidArgument(
                    "embedding response returned invalid or duplicate index",
                ));
            }
            if item.embedding.len() != self.dimensions
                || item.embedding.iter().any(|v| !v.is_finite())
            {
                return Err(Error::InvalidArgument(
                    "embedding vector dimension or finiteness mismatch",
                ));
            }
            ordered[slot] = Some(item.embedding);
        }

        ordered
            .into_iter()
            .map(|opt| {
                opt.ok_or(Error::InvalidArgument(
                    "embedding response missing expected index",
                ))
            })
            .collect()
    }
}

fn parse_endpoint_url(url: &str) -> Result<ParsedEndpoint> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(Error::InvalidArgument("unsupported embed URL scheme"));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path_raw = &rest[authority_end..];
    let path_and_query = if path_raw.is_empty() || path_raw.starts_with('#') {
        "/".to_owned()
    } else if let Some((pq, _frag)) = path_raw.split_once('#') {
        if pq.is_empty() {
            "/".to_owned()
        } else {
            pq.to_owned()
        }
    } else {
        path_raw.to_owned()
    };

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(ipv6_rest) = authority.strip_prefix('[') {
        let Some(end) = ipv6_rest.find(']') else {
            return Err(Error::InvalidArgument("malformed IPv6 host"));
        };
        let host = format!("[{}]", &ipv6_rest[..end]);
        let after = &ipv6_rest[end + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| Error::InvalidArgument("invalid port"))?
        } else {
            default_port
        };
        (host, port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| Error::InvalidArgument("invalid port"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };

    Ok(ParsedEndpoint {
        is_https,
        host,
        port,
        host_header: authority.to_owned(),
        path_and_query,
    })
}

fn resolve_and_verify_ssrf(
    parsed: &ParsedEndpoint,
    allow_local_loopback: bool,
) -> Result<SocketAddr> {
    let bare_host = parsed.host.trim_matches(|c| c == '[' || c == ']');
    let addrs: Vec<SocketAddr> = (bare_host, parsed.port)
        .to_socket_addrs()
        .map_err(|e| Error::Backend(format!("embed DNS resolution failed: {e}").into()))?
        .collect();
    if addrs.is_empty() {
        return Err(Error::Backend(
            "embed DNS resolution returned no addresses".into(),
        ));
    }
    for addr in &addrs {
        verify_resolved_ip(addr.ip(), parsed.is_https, allow_local_loopback)?;
    }
    Ok(addrs[0])
}

fn verify_resolved_ip(ip: IpAddr, is_https: bool, allow_local_loopback: bool) -> Result<()> {
    let is_loopback = match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    };
    if is_loopback {
        if !allow_local_loopback {
            return Err(Error::InvalidArgument(
                "resolved loopback address requires allow_local_loopback=true",
            ));
        }
        return Ok(());
    }
    if !is_https {
        return Err(Error::InvalidArgument(
            "non-loopback embed endpoint requires https://",
        ));
    }
    let forbidden = match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    };
    if forbidden {
        return Err(Error::InvalidArgument(
            "resolved IP targets a forbidden private/link-local/unspecified range",
        ));
    }
    Ok(())
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_unspecified()
        || oct[0] == 0
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
        || (oct[0] == 198 && (oct[1] & 0b1111_1110) == 18)
        || oct[0] >= 240
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4.is_loopback() || is_forbidden_v4(v4);
    }
    let s0 = ip.segments()[0];
    ip.is_unspecified()
        || ip.is_multicast()
        || (s0 & 0xfe00) == 0xfc00
        || (s0 & 0xffc0) == 0xfe80
        || (s0 & 0xffc0) == 0xfec0
        || (s0 == 0x2001 && ip.segments()[1] == 0x0db8)
}

fn try_parse_complete_http_response(raw: &[u8]) -> Result<Option<(u16, Vec<u8>)>> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| Error::Backend("non-UTF8 HTTP headers from embedder".into()))?;
    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_len = val.trim().parse::<usize>().ok();
            }
        }
    }
    let body_slice = &raw[hdr_end + 4..];
    if is_chunked {
        if !body_slice.windows(5).any(|w| w == b"0\r\n\r\n")
            && !body_slice.starts_with(b"0\r\n\r\n")
        {
            return Ok(None);
        }
        return parse_http_response(raw).map(Some);
    }
    if let Some(len) = content_len {
        if body_slice.len() < len {
            return Ok(None);
        }
        return parse_http_response(raw).map(Some);
    }
    Ok(None)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(Error::Backend(
            "malformed HTTP response from embedder".into(),
        ));
    };
    let head = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| Error::Backend("non-UTF8 HTTP headers from embedder".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::Backend("missing HTTP status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| Error::Backend("invalid HTTP status code".into()))?;

    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_len = val.trim().parse::<usize>().ok();
            }
        }
    }

    let body_slice = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_len {
        if body_slice.len() < len {
            return Err(Error::Backend("truncated HTTP response body".into()));
        }
        body_slice[..len].to_vec()
    } else {
        body_slice.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(Error::Backend("malformed chunked response".into()));
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .map_err(|_| Error::Backend("invalid chunk size header".into()))?;
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| Error::Backend("invalid chunk hex size".into()))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err(Error::Backend("truncated chunk payload".into()));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn ssrf_guard_and_secret_redaction() -> Result<()> {
        let bad = EmbedEndpointConfig {
            endpoint_url: "http://169.254.169.254/latest/meta-data".into(),
            model: "m".into(),
            api_key: Some("sk-secret-value-1234".into()),
            dimensions: 4,
            allow_local_loopback: true,
        };
        assert!(HttpChunkEmbedder::new(&bad).is_err());

        let valid = EmbedEndpointConfig {
            endpoint_url: "http://127.0.0.1:8080/v1/embeddings".into(),
            model: "text-embedding-3-small".into(),
            api_key: Some("sk-secret-value-1234".into()),
            dimensions: 4,
            allow_local_loopback: true,
        };
        let embedder = HttpChunkEmbedder::new(&valid)?;
        let dbg = format!("{embedder:?}");
        assert!(!dbg.contains("sk-secret-value-1234"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(
            !embedder
                .scrub_secret("Bearer sk-secret-value-1234 denied".into())
                .contains("sk-secret-value-1234")
        );
        Ok(())
    }

    #[test]
    fn posts_openai_embeddings_and_handles_chunked_and_errors() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let handle = std::thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut hdr_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if hdr_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end = Some(pos + 4);
                        for line in String::from_utf8_lossy(&raw[..pos]).split("\r\n") {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = hdr_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let req_txt = String::from_utf8_lossy(&raw);
                assert!(req_txt.contains("POST /v1/embeddings HTTP/1.1"));
                assert!(req_txt.contains("Authorization: Bearer sk-test-9876"));
                if idx == 0 {
                    let json = r#"{"data":[{"index":1,"embedding":[0.0,1.0,0.0,0.0]},{"index":0,"embedding":[1.0,0.0,0.0,0.0]}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                        json.len()
                    );
                    stream.write_all(resp.as_bytes()).expect("write");
                } else {
                    let body = "upstream error sk-test-9876";
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).expect("write");
                }
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let cfg = EmbedEndpointConfig {
            endpoint_url: format!("http://{addr}/v1/embeddings"),
            model: "nomic-embed-text".into(),
            api_key: Some("sk-test-9876".into()),
            dimensions: 4,
            allow_local_loopback: true,
        };
        let embedder = HttpChunkEmbedder::new(&cfg)?;
        let vecs = embedder.embed_batch(&["alpha", "beta"])?;
        assert_eq!(
            vecs,
            vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]]
        );

        let err = embedder.embed_batch(&["gamma"]).expect_err("expected 503");
        let msg = err.to_string();
        assert!(
            !msg.contains("sk-test-9876"),
            "secret leaked in error: {msg}"
        );
        handle.join().expect("server thread");
        Ok(())
    }
}
