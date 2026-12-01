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
            .worker_threads(2)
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
            // Sync bridge from caller thread to the dedicated embedder Tokio runtime.
            #[allow(clippy::disallowed_methods)]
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
            tokio::time::timeout(timeout, async move {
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
            .await
            .map_err(|_| Error::Backend("embed request timed out".into()))?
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
mod tests;

#[cfg(test)]
mod runtime_hygiene_tests {
    use super::*;

    #[test]
    fn run_embed_future_does_not_starve_multithread_tokio_workers() -> Result<()> {
        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        mt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..8usize {
                set.spawn(async move {
                    run_embed_future(async move {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Ok(i + 1)
                    })
                });
            }
            let mut out = Vec::new();
            while let Some(res) = set.join_next().await {
                out.push(res.unwrap().unwrap());
            }
            out.sort_unstable();
            assert_eq!(out, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        });
        Ok(())
    }
}
