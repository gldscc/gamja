#![forbid(unsafe_code)]
//! Mode 2 OpenAI-compatible `/v1/embeddings` HTTP/HTTPS client with SSRF guards,
//! custom DNS pinning, HTTP keep-alive connection pooling, and `Zeroizing` credential redaction.

use contracts::auto_rag::{EmbedEndpointConfig, validate_embed_url};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc, time::Duration};
use table::auto_rag::ChunkEmbedder;
use transport::http_client::{
    Bytes, HttpClient, HttpClientConfig, HttpClientError, HttpRequest, SsrfSafeResolver, TlsMode,
};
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

fn build_http_client(
    resolver: Arc<SsrfSafeResolver>,
    allow_local_loopback: bool,
    timeout: Duration,
) -> Result<HttpClient> {
    HttpClient::new(HttpClientConfig {
        tls: TlsMode::WebPki,
        https_only: !allow_local_loopback,
        connect_timeout: timeout,
        request_timeout: timeout,
        pool_idle_timeout: POOL_IDLE_TIMEOUT,
        pool_max_idle_per_host: POOL_MAX_IDLE_PER_HOST,
        max_response_bytes: MAX_EMBED_RESPONSE_BYTES,
        resolver: Some(resolver),
        ..HttpClientConfig::default()
    })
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
    runtime: tokio::runtime::Handle,
    client: HttpClient,
}

impl HttpChunkEmbedder {
    /// Validate `config` via [`EmbedEndpointConfig::validate`] and construct an embedder
    /// bound to the injected Tokio `runtime` handle.
    pub fn new(config: &EmbedEndpointConfig, runtime: tokio::runtime::Handle) -> Result<Self> {
        config.validate()?;
        let resolver = Arc::new(SsrfSafeResolver::new(config.allow_local_loopback));
        let client =
            build_http_client(resolver, config.allow_local_loopback, DEFAULT_EMBED_TIMEOUT)?;
        Ok(Self {
            endpoint_url: config.endpoint_url.clone(),
            model: config.model.clone(),
            api_key: config
                .api_key
                .as_ref()
                .map(|k| Zeroizing::new(k.expose_secret().to_owned())),
            dimensions: config.dimensions,
            allow_local_loopback: config.allow_local_loopback,
            timeout: DEFAULT_EMBED_TIMEOUT,
            runtime,
            client,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        let resolver = Arc::new(SsrfSafeResolver::new(self.allow_local_loopback));
        if let Ok(client) = build_http_client(resolver, self.allow_local_loopback, self.timeout) {
            self.client = client;
        }
        self
    }

    #[cfg(test)]
    fn with_dns_override(mut self, addrs: Vec<std::net::SocketAddr>) -> Result<Self> {
        let resolver = Arc::new(SsrfSafeResolver::with_static_addrs(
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
        let mut req = HttpRequest::post(&self.endpoint_url)
            .header("Content-Type", "application/json")
            .map_err(|e| Error::Backend(e.to_string().into()))?
            .header("Accept", "application/json")
            .map_err(|e| Error::Backend(e.to_string().into()))?
            .body(Bytes::from(body))
            .timeout(self.timeout)
            .max_response_bytes(MAX_EMBED_RESPONSE_BYTES);
        if let Some(token) = &self.api_key {
            req = req
                .bearer_auth(token.as_str())
                .map_err(|e| Error::Backend(self.scrub_secret(e.to_string()).into()))?;
        }

        let resp = self
            .client
            .send_on(&self.runtime, req)
            .map_err(|err| match err {
                // Embedding is a side-effect-free read, so a timeout is a plain
                // retryable backend failure rather than transport's ambiguous
                // `OutcomeUnknown` write outcome.
                HttpClientError::Timeout => Error::backend_message("embed request timed out"),
                // The size limit carries no caller text, so transport's mapping is exact.
                HttpClientError::BodyTooLarge(_) => Error::from(err),
                // Everything else may echo request details; scrub the bearer secret.
                other => Error::Backend(
                    self.scrub_secret(format!("embed request failed: {other}"))
                        .into(),
                ),
            })?;

        if !resp.status.is_success() {
            let preview_len = resp.body.len().min(256);
            let preview = String::from_utf8_lossy(&resp.body[..preview_len]);
            return Err(Error::Backend(
                self.scrub_secret(format!(
                    "embed endpoint returned HTTP {}: {preview}",
                    resp.status.as_u16()
                ))
                .into(),
            ));
        }
        Ok(resp.body.to_vec())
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
        validate_embed_url(&self.endpoint_url, self.allow_local_loopback)?;
        let req_bytes = serde_json::to_vec(&OpenAiEmbedRequest {
            model: &self.model,
            input: texts,
            dimensions: self.dimensions,
        })
        .map_err(Error::backend)?;

        let resp_bytes = self.post_json(req_bytes)?;
        let decoded: OpenAiEmbedResponse = serde_json::from_slice(&resp_bytes).map_err(|e| {
            Error::Backend(self.scrub_secret(format!("invalid embed JSON: {e}")).into())
        })?;
        if decoded.data.len() != texts.len() {
            return Err(Error::backend_message(
                "embedding server returned mismatched vector count",
            ));
        }

        let mut ordered: Vec<Option<Vec<f32>>> = vec![None; texts.len()];
        for (pos, item) in decoded.data.into_iter().enumerate() {
            let slot = item.index.unwrap_or(pos);
            if slot >= texts.len() || ordered[slot].is_some() {
                return Err(Error::InvalidArgument(
                    "embedding response returned invalid or duplicate index".into(),
                ));
            }
            if item.embedding.len() != self.dimensions
                || item.embedding.iter().any(|v| !v.is_finite())
            {
                return Err(Error::InvalidArgument(
                    "embedding vector dimension or finiteness mismatch".into(),
                ));
            }
            ordered[slot] = Some(item.embedding);
        }

        ordered
            .into_iter()
            .map(|opt| {
                opt.ok_or(Error::InvalidArgument(
                    "embedding response missing expected index".into(),
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod runtime_hygiene_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn injected_handle_does_not_starve_multithread_tokio_workers() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let srv = std::thread::spawn(move || {
            for _ in 0..8 {
                let (mut st, _) = listener.accept().unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = st.read(&mut buf);
                    let body = r#"{"data":[{"index":0,"embedding":[1.0,2.0]}]}"#;
                    let _ = write!(
                        st,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });

        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let emb = HttpChunkEmbedder::new(
            &EmbedEndpointConfig {
                endpoint_url: format!("http://{addr}/v1/embeddings"),
                model: "test-embed".into(),
                api_key: None,
                dimensions: 2,
                allow_local_loopback: true,
            },
            mt.handle().clone(),
        )?;
        mt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..8usize {
                let emb = emb.clone();
                set.spawn(async move {
                    let out = emb.embed_batch(&["hi"])?;
                    assert_eq!(out, vec![vec![1.0, 2.0]]);
                    Ok::<_, Error>(i + 1)
                });
            }
            let mut out = Vec::new();
            while let Some(res) = set.join_next().await {
                out.push(res.unwrap().unwrap());
            }
            out.sort_unstable();
            assert_eq!(out, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        });
        srv.join().unwrap();
        Ok(())
    }
}
