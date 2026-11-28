#![forbid(unsafe_code)]
//! Mode 2 OpenAI-compatible `/v1/embeddings` HTTP/HTTPS client with SSRF guards,
//! custom DNS pinning, HTTP keep-alive connection pooling, and `Zeroizing` credential redaction.

use contracts::auto_rag::{EmbedEndpointConfig, validate_embed_endpoint_url};
use model::{Error, Result};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, OnceLock, mpsc},
    time::Duration,
};
use table::auto_rag::ChunkEmbedder;
use zeroize::Zeroizing;

const MAX_EMBED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_EMBED_TIMEOUT: Duration = Duration::from_secs(15);
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const POOL_MAX_IDLE_PER_HOST: usize = 8;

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

fn embed_runtime() -> Result<&'static tokio::runtime::Runtime> {
    static RT: OnceLock<std::result::Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    let res = RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("gamja-embed-io")
            .enable_all()
            .build()
            .map_err(|e| format!("failed to initialize embedder runtime: {e}"))
    });
    res.as_ref()
        .map_err(|msg| Error::Backend(msg.clone().into()))
}

fn run_embed_future<F, T>(fut: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let rt = embed_runtime()?;
    match tokio::runtime::Handle::try_current() {
        Err(_) => rt.block_on(fut),
        Ok(handle) => {
            let (tx, rx) = mpsc::sync_channel(1);
            rt.spawn(async move {
                let _ = tx.send(fut.await);
            });
            let recv = if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| rx.recv())
            } else {
                rx.recv()
            };
            recv.map_err(|_| Error::Backend("embedder task aborted".into()))?
        }
    }
}

#[derive(Clone, Debug)]
struct SsrfSafeDnsResolver {
    is_https: bool,
    allow_local_loopback: bool,
    #[cfg(test)]
    override_addrs: Option<Vec<SocketAddr>>,
}

impl SsrfSafeDnsResolver {
    fn new(is_https: bool, allow_local_loopback: bool) -> Self {
        Self {
            is_https,
            allow_local_loopback,
            #[cfg(test)]
            override_addrs: None,
        }
    }

    #[cfg(test)]
    fn with_override(is_https: bool, allow_local_loopback: bool, addrs: Vec<SocketAddr>) -> Self {
        Self {
            is_https,
            allow_local_loopback,
            override_addrs: Some(addrs),
        }
    }

    fn verify_and_pin_addrs(
        addrs: Vec<SocketAddr>,
        is_https: bool,
        allow_local_loopback: bool,
    ) -> Result<Vec<SocketAddr>> {
        if addrs.is_empty() {
            return Err(Error::Backend(
                "embed DNS resolution returned no addresses".into(),
            ));
        }
        for addr in &addrs {
            verify_resolved_ip(addr.ip(), is_https, allow_local_loopback)?;
        }
        Ok(addrs)
    }
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let is_https = self.is_https;
        let allow_local_loopback = self.allow_local_loopback;
        #[cfg(test)]
        let override_addrs = self.override_addrs.clone();

        Box::pin(async move {
            #[cfg(test)]
            let raw_addrs = match override_addrs {
                Some(addrs) => addrs,
                None => resolve_host_addrs(&host).await?,
            };
            #[cfg(not(test))]
            let raw_addrs = resolve_host_addrs(&host).await?;

            let verified = Self::verify_and_pin_addrs(raw_addrs, is_https, allow_local_loopback)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: Addrs = Box::new(verified.into_iter());
            Ok(addrs)
        })
    }
}

async fn resolve_host_addrs(
    host: &str,
) -> std::result::Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let bare_host = host.trim_matches(|c| c == '[' || c == ']');
    let addrs = tokio::net::lookup_host((bare_host, 0)).await.map_err(
        |e| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(Error::Backend(
                format!("embed DNS resolution failed: {e}").into(),
            ))
        },
    )?;
    Ok(addrs.collect())
}

fn build_http_client(
    resolver: Arc<SsrfSafeDnsResolver>,
    allow_local_loopback: bool,
    timeout: Duration,
) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(!allow_local_loopback)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(timeout)
        .timeout(timeout)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
        .dns_resolver(resolver)
        .build()
        .map_err(|e| Error::Backend(format!("failed to build embed HTTP client: {e}").into()))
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
    client: reqwest::Client,
}

impl HttpChunkEmbedder {
    /// Validate `config` via [`EmbedEndpointConfig::validate`] and construct an embedder.
    pub fn new(config: &EmbedEndpointConfig) -> Result<Self> {
        config.validate()?;
        let is_https = config.endpoint_url.starts_with("https://");
        let resolver = Arc::new(SsrfSafeDnsResolver::new(
            is_https,
            config.allow_local_loopback,
        ));
        let client =
            build_http_client(resolver, config.allow_local_loopback, DEFAULT_EMBED_TIMEOUT)?;
        Ok(Self {
            endpoint_url: config.endpoint_url.clone(),
            model: config.model.clone(),
            api_key: config.api_key.as_ref().map(|k| Zeroizing::new(k.clone())),
            dimensions: config.dimensions,
            allow_local_loopback: config.allow_local_loopback,
            timeout: DEFAULT_EMBED_TIMEOUT,
            client,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        let is_https = self.endpoint_url.starts_with("https://");
        let resolver = Arc::new(SsrfSafeDnsResolver::new(
            is_https,
            self.allow_local_loopback,
        ));
        if let Ok(client) = build_http_client(resolver, self.allow_local_loopback, self.timeout) {
            self.client = client;
        }
        self
    }

    #[cfg(test)]
    fn with_dns_override(mut self, addrs: Vec<SocketAddr>) -> Result<Self> {
        let is_https = self.endpoint_url.starts_with("https://");
        let resolver = Arc::new(SsrfSafeDnsResolver::with_override(
            is_https,
            self.allow_local_loopback,
            addrs,
        ));
        self.client = build_http_client(resolver, self.allow_local_loopback, self.timeout)?;
        Ok(self)
    }

    fn scrub_secret(&self, msg: String) -> String {
        scrub_secret_with(&self.api_key, msg)
    }

    fn post_json(&self, body: Vec<u8>) -> Result<Vec<u8>> {
        let client = self.client.clone();
        let endpoint_url = self.endpoint_url.clone();
        let api_key = self.api_key.clone();
        let timeout = self.timeout;

        run_embed_future(async move {
            let mut req = client
                .post(&endpoint_url)
                .timeout(timeout)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(reqwest::header::ACCEPT, "application/json")
                .body(body);
            if let Some(token) = &api_key {
                req = req.bearer_auth(token.as_str());
            }

            let mut resp = req.send().await.map_err(|e| {
                Error::Backend(
                    scrub_secret_with(&api_key, format!("embed request failed: {e}")).into(),
                )
            })?;
            let status = resp.status();
            if resp
                .content_length()
                .is_some_and(|len| len > MAX_EMBED_RESPONSE_BYTES as u64)
            {
                return Err(Error::ResourceExhausted(
                    "embedding response exceeded 16 MiB cap".into(),
                ));
            }

            let mut resp_bytes = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                Error::Backend(
                    scrub_secret_with(&api_key, format!("embed read failed: {e}")).into(),
                )
            })? {
                if resp_bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|total| total > MAX_EMBED_RESPONSE_BYTES)
                {
                    return Err(Error::ResourceExhausted(
                        "embedding response exceeded 16 MiB cap".into(),
                    ));
                }
                resp_bytes.extend_from_slice(&chunk);
            }

            if !status.is_success() {
                let preview = String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(256)]);
                return Err(Error::Backend(
                    scrub_secret_with(
                        &api_key,
                        format!(
                            "embed endpoint returned HTTP {}: {preview}",
                            status.as_u16()
                        ),
                    )
                    .into(),
                ));
            }
            Ok(resp_bytes)
        })
    }
}

fn scrub_secret_with(api_key: &Option<Zeroizing<String>>, msg: String) -> String {
    match api_key {
        Some(secret) if !secret.is_empty() => msg.replace(secret.as_str(), "[REDACTED]"),
        _ => msg,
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
        let req_bytes = serde_json::to_vec(&OpenAiEmbedRequest {
            model: &self.model,
            input: texts,
            dimensions: self.dimensions,
        })
        .map_err(|e| Error::Backend(Box::new(e)))?;

        let resp_bytes = self.post_json(req_bytes)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    fn read_http_request(stream: &mut std::net::TcpStream) -> Option<String> {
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
        hdr_end.map(|_| String::from_utf8_lossy(&raw).into_owned())
    }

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
    fn custom_dns_resolver_enforces_ssrf_and_pins_resolved_ip() -> Result<()> {
        let rt = embed_runtime()?;
        let resolve = |resolver: &SsrfSafeDnsResolver, host: &str| {
            let name: Name = host.parse().expect("valid DNS name");
            rt.block_on(resolver.resolve(name))
                .map(|addrs| addrs.collect::<Vec<_>>())
        };

        // Reject loopback when allow_local_loopback = false.
        let r_no_loop = SsrfSafeDnsResolver::with_override(
            true,
            false,
            vec![SocketAddr::from(([127, 0, 0, 1], 443))],
        );
        assert!(resolve(&r_no_loop, "evil.example.com").is_err());

        // Reject IPv6 loopback and IPv4-mapped loopback when allow_local_loopback = false.
        let r_v6_loop = SsrfSafeDnsResolver::with_override(
            true,
            false,
            vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443)],
        );
        assert!(resolve(&r_v6_loop, "evil.example.com").is_err());

        let r_mapped_loop = SsrfSafeDnsResolver::with_override(
            true,
            false,
            vec![SocketAddr::new(
                IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                443,
            )],
        );
        assert!(resolve(&r_mapped_loop, "evil.example.com").is_err());

        // Reject private / link-local / CGNAT / ULA targets even over HTTPS.
        for forbidden_ip in [
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6("fe80::1".parse().expect("valid v6")),
            IpAddr::V6("fd00::1".parse().expect("valid v6")),
        ] {
            let resolver = SsrfSafeDnsResolver::with_override(
                true,
                true,
                vec![SocketAddr::new(forbidden_ip, 443)],
            );
            assert!(
                resolve(&resolver, "rebind.example.com").is_err(),
                "expected {forbidden_ip} to be rejected"
            );
        }

        // Reject mixed public + private DNS responses (fail closed).
        let r_mixed = SsrfSafeDnsResolver::with_override(
            true,
            true,
            vec![
                SocketAddr::from(([93, 184, 216, 34], 443)),
                SocketAddr::from(([169, 254, 169, 254], 443)),
            ],
        );
        assert!(resolve(&r_mixed, "mixed.example.com").is_err());

        // Reject empty resolution and non-HTTPS public resolution.
        let r_empty = SsrfSafeDnsResolver::with_override(true, true, Vec::new());
        assert!(resolve(&r_empty, "empty.example.com").is_err());

        let r_plain_public = SsrfSafeDnsResolver::with_override(
            false,
            true,
            vec![SocketAddr::from(([93, 184, 216, 34], 80))],
        );
        assert!(resolve(&r_plain_public, "localhost").is_err());

        // Pin verified public IP addresses when valid.
        let expected = vec![SocketAddr::from(([93, 184, 216, 34], 443))];
        let r_ok = SsrfSafeDnsResolver::with_override(true, false, expected.clone());
        assert_eq!(
            resolve(&r_ok, "api.openai.com").expect("valid public resolution"),
            expected
        );

        // Pin loopback via DNS override on an HttpChunkEmbedder request to localhost.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let req_txt = read_http_request(&mut stream).expect("http request");
            assert!(req_txt.contains("POST /v1/embeddings HTTP/1.1"));
            let json = r#"{"data":[{"index":0,"embedding":[0.25,0.75]}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
            let _ = stream.flush();
        });

        let cfg = EmbedEndpointConfig {
            endpoint_url: format!("http://localhost:{}/v1/embeddings", addr.port()),
            model: "m".into(),
            api_key: None,
            dimensions: 2,
            allow_local_loopback: true,
        };
        let embedder = HttpChunkEmbedder::new(&cfg)?.with_dns_override(vec![addr])?;
        let vecs = embedder.embed_batch(&["pinned"])?;
        assert_eq!(vecs, vec![vec![0.25, 0.75]]);
        server.join().expect("server thread");
        Ok(())
    }

    #[test]
    fn posts_openai_embeddings_and_handles_chunked_and_errors() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let handle = std::thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let req_txt = read_http_request(&mut stream).expect("http request");
                assert!(req_txt.contains("POST /v1/embeddings HTTP/1.1"));
                assert!(
                    req_txt.contains("authorization: Bearer sk-test-9876")
                        || req_txt.contains("Authorization: Bearer sk-test-9876")
                );
                if idx == 0 {
                    let json = r#"{"data":[{"index":1,"embedding":[0.0,1.0,0.0,0.0]},{"index":0,"embedding":[1.0,0.0,0.0,0.0]}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                        json.len()
                    );
                    stream.write_all(resp.as_bytes()).expect("write");
                } else {
                    let body = "upstream error sk-test-9876";
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    #[test]
    fn reuses_http_keep_alive_connection_across_batches() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("single keep-alive accept");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            for step in 0..3 {
                let req_txt = read_http_request(&mut stream).expect("request on pooled socket");
                assert!(req_txt.contains("POST /v1/embeddings HTTP/1.1"));
                let json = format!(
                    r#"{{"data":[{{"index":0,"embedding":[{}.0,1.0]}}]}}"#,
                    step + 1
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
                    json.len()
                );
                stream.write_all(resp.as_bytes()).expect("write");
                stream.flush().expect("flush");
            }
        });

        let cfg = EmbedEndpointConfig {
            endpoint_url: format!("http://{addr}/v1/embeddings"),
            model: "nomic-embed-text".into(),
            api_key: None,
            dimensions: 2,
            allow_local_loopback: true,
        };
        let embedder = HttpChunkEmbedder::new(&cfg)?;
        assert_eq!(embedder.embed_batch(&["one"])?, vec![vec![1.0, 1.0]]);
        assert_eq!(embedder.embed_batch(&["two"])?, vec![vec![2.0, 1.0]]);

        // Also verify calling inside an active Tokio runtime shares the same keep-alive pool.
        let rt_ct = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let third = rt_ct.block_on(async { embedder.embed_batch(&["three"]) })?;
        assert_eq!(third, vec![vec![3.0, 1.0]]);

        handle.join().expect("server thread");
        Ok(())
    }

    #[test]
    fn rejects_redirects_and_oversized_responses() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let handle = std::thread::spawn(move || {
            // 1. 302 redirect attempt to metadata IP must not be followed.
            {
                let (mut stream, _) = listener.accept().expect("accept 1");
                let _ = read_http_request(&mut stream);
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 8\r\nConnection: close\r\n\r\nredirect";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            // 2. Oversized Content-Length header (> 16 MiB) rejected before buffering.
            {
                let (mut stream, _) = listener.accept().expect("accept 2");
                let _ = read_http_request(&mut stream);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_EMBED_RESPONSE_BYTES + 1
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            // 3. Oversized chunked body (> 16 MiB) without Content-Length rejected while streaming.
            {
                let (mut stream, _) = listener.accept().expect("accept 3");
                let _ = read_http_request(&mut stream);
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let chunk_data = vec![b'a'; 1024 * 1024];
                let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                for _ in 0..17 {
                    if stream.write_all(chunk_hdr.as_bytes()).is_err()
                        || stream.write_all(&chunk_data).is_err()
                        || stream.write_all(b"\r\n").is_err()
                    {
                        break;
                    }
                }
                let _ = stream.flush();
            }
        });

        let cfg = EmbedEndpointConfig {
            endpoint_url: format!("http://{addr}/v1/embeddings"),
            model: "nomic-embed-text".into(),
            api_key: None,
            dimensions: 2,
            allow_local_loopback: true,
        };
        let embedder = HttpChunkEmbedder::new(&cfg)?;

        let err_redir = embedder
            .embed_batch(&["redir"])
            .expect_err("expected 302 rejection");
        assert!(
            matches!(err_redir, Error::Backend(_)) && err_redir.to_string().contains("HTTP 302"),
            "unexpected redirect error: {err_redir}"
        );

        let err_cl = embedder
            .embed_batch(&["oversize-cl"])
            .expect_err("expected oversized content-length rejection");
        assert!(
            matches!(err_cl, Error::ResourceExhausted(_)),
            "unexpected content-length error: {err_cl}"
        );

        let err_chunked = embedder
            .embed_batch(&["oversize-chunked"])
            .expect_err("expected oversized chunked rejection");
        assert!(
            matches!(err_chunked, Error::ResourceExhausted(_)),
            "unexpected chunked error: {err_chunked}"
        );

        handle.join().expect("server thread");
        Ok(())
    }

    #[test]
    fn validates_response_shape_and_handles_timeout() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let handle = std::thread::spawn(move || {
            // 1. Dimension mismatch.
            {
                let (mut stream, _) = listener.accept().expect("accept 1");
                let _ = read_http_request(&mut stream);
                let json = r#"{"data":[{"index":0,"embedding":[1.0]}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            // 2. Duplicate index.
            {
                let (mut stream, _) = listener.accept().expect("accept 2");
                let _ = read_http_request(&mut stream);
                let json = r#"{"data":[{"index":0,"embedding":[1.0,2.0]},{"index":0,"embedding":[3.0,4.0]}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            // 3. Stalled response to trigger request timeout.
            {
                let (mut stream, _) = listener.accept().expect("accept 3");
                let _ = read_http_request(&mut stream);
                std::thread::sleep(Duration::from_millis(250));
            }
        });

        let cfg = EmbedEndpointConfig {
            endpoint_url: format!("http://{addr}/v1/embeddings"),
            model: "nomic-embed-text".into(),
            api_key: None,
            dimensions: 2,
            allow_local_loopback: true,
        };
        let embedder = HttpChunkEmbedder::new(&cfg)?.with_timeout(Duration::from_millis(80));

        let err_dim = embedder
            .embed_batch(&["dim"])
            .expect_err("expected dimension mismatch");
        assert!(matches!(err_dim, Error::InvalidArgument(_)));

        let err_dup = embedder
            .embed_batch(&["a", "b"])
            .expect_err("expected duplicate index");
        assert!(matches!(err_dup, Error::InvalidArgument(_)));

        let err_timeout = embedder
            .embed_batch(&["slow"])
            .expect_err("expected request timeout");
        assert!(matches!(err_timeout, Error::Backend(_)));

        handle.join().expect("server thread");
        Ok(())
    }
}
