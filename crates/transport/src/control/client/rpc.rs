//! Multi-seed leader-redirect RPC transport, quorum failover, and keep-alive consensus RPCs.

use super::{
    ControllerClient, MAX_CTRL_REPLY_BYTES,
    delivery::{Replay, SeedEvent, deliver},
};
use crate::{
    bootstrap::parse_https_origin,
    rpc::{http_ctrl::HttpCtrlClient, http_json::decode_domain_error},
};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, LeaderRedirect, VoteReply, VoteRequest,
    },
    replication::{ReplicateReply, ReplicatedBatch},
};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Duration;

/// Flyweight keep-alive mTLS client for direct peer-to-peer `gamja-controller` consensus RPCs.
///
/// Parses the mTLS PEM bundle once on construction into a shared [`HttpCtrlClient`] and reuses
/// its sharded HTTP/1.1 keep-alive connection pool across `request_vote`, `consensus_heartbeat`,
/// and `replicate_batch` RPCs without per-RPC PEM parsing or TLS handshakes.
#[derive(Clone)]
pub struct ConsensusPeerClient {
    http: HttpCtrlClient,
}

impl ConsensusPeerClient {
    /// Construct a keep-alive consensus peer client from `(ca_pem, cert_pem, key_pem)`.
    pub fn new(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let http = build_mtls_http_client(ca_pem, cert_pem, key_pem)?;
        Ok(Self { http })
    }

    /// Direct single-peer consensus vote RPC used between `gamja-controller` peers.
    pub fn request_vote(
        &self,
        peer_origin: &str,
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply> {
        self.post_json(peer_origin, "/v1/ctrl/consensus/vote", req, timeout)
    }

    /// Direct single-peer consensus heartbeat RPC used between `gamja-controller` peers.
    pub fn consensus_heartbeat(
        &self,
        peer_origin: &str,
        req: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        self.post_json(peer_origin, "/v1/ctrl/consensus/heartbeat", req, timeout)
    }

    /// Direct single-peer controller quorum log replication RPC over `:7443` HTTPS mTLS.
    pub fn replicate_batch(
        &self,
        peer_origin: &str,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply> {
        self.post_json(peer_origin, "/v1/ctrl/consensus/replicate", batch, timeout)
    }

    fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        peer_origin: &str,
        path: &str,
        req: &Req,
        timeout: Duration,
    ) -> Result<Resp> {
        let origin = normalize_origin(peer_origin)?;
        let payload = serde_json::to_vec(req).map_err(Error::backend)?;
        let resp = self
            .http
            .post_json(&origin, path, payload, MAX_CTRL_REPLY_BYTES, timeout)?;
        if resp.status != 200 {
            return Err(decode_domain_error(resp.status, &resp.body));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|_| Error::Corruption("invalid consensus JSON reply".into()))
    }
}

impl ControllerClient {
    /// Mutating controller request: replayed on another seed only after a
    /// definite non-delivery ([`Replay::AtMostOnce`]).
    pub(crate) fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
        timeout_override: Option<Duration>,
    ) -> Result<Resp> {
        self.request_json(path, req, timeout_override, Replay::AtMostOnce)
    }

    /// Read-only or convergent controller request ([`Replay::Idempotent`]).
    pub(crate) fn query_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
        timeout_override: Option<Duration>,
    ) -> Result<Resp> {
        self.request_json(path, req, timeout_override, Replay::Idempotent)
    }

    fn request_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
        timeout_override: Option<Duration>,
        replay: Replay,
    ) -> Result<Resp> {
        let payload = serde_json::to_vec(req).map_err(Error::backend)?;
        let (http, order, base_timeout) = {
            let guard = self.inner.read();
            let mut order = Vec::with_capacity(guard.seeds.len() + 1);
            if let Some(leader) = &guard.preferred_leader {
                order.push(leader.clone());
            }
            for seed in &guard.seeds {
                if !order.contains(seed) {
                    order.push(seed.clone());
                }
            }
            (guard.http.clone(), order, guard.timeout)
        };
        let timeout = timeout_override.unwrap_or(base_timeout);
        let body = deliver(
            order,
            replay,
            |origin| http.post_json(origin, path, payload.clone(), MAX_CTRL_REPLY_BYTES, timeout),
            |event| match event {
                SeedEvent::Answered(origin) | SeedEvent::Redirected(origin) => {
                    self.set_preferred(origin.to_owned())
                }
                SeedEvent::Failed(origin) => self.clear_preferred_if(origin),
            },
        )?;
        serde_json::from_slice(&body)
            .map_err(|_| Error::Corruption("invalid controller JSON reply".into()))
    }

    fn set_preferred(&self, origin: String) {
        self.inner.write().preferred_leader = Some(origin);
    }

    fn clear_preferred_if(&self, origin: &str) {
        let mut guard = self.inner.write();
        if guard.preferred_leader.as_deref() == Some(origin) {
            guard.preferred_leader = None;
        }
    }
}

pub(super) fn build_mtls_http_client(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<HttpCtrlClient> {
    let tls = pki::tls::client(ca_pem, cert_pem, key_pem)?;
    Ok(HttpCtrlClient::new(tls.http_config))
}

pub(super) fn normalize_seeds(seeds: &[String]) -> Result<Vec<String>> {
    if seeds.is_empty() {
        return Err(Error::InvalidArgument(
            "controller client requires at least one seed URL".into(),
        ));
    }
    let mut out = Vec::with_capacity(seeds.len());
    for raw in seeds {
        let normalized = normalize_origin(raw)?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn normalize_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let with_scheme = if trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else if !trimmed.contains("://") {
        format!("https://{trimmed}")
    } else {
        return Err(Error::InvalidArgument(
            "controller seed URL must use https://".into(),
        ));
    };
    parse_https_origin(&with_scheme)?;
    Ok(with_scheme)
}

pub(super) fn extract_redirect_target(
    header_leader: Option<String>,
    body: &[u8],
) -> Option<String> {
    if let Ok(redirect) = serde_json::from_slice::<LeaderRedirect>(body)
        && let Some(addr) = redirect.leader_addr
        && let Ok(norm) = normalize_origin(&addr)
    {
        return Some(norm);
    }
    header_leader.and_then(|h| normalize_origin(&h).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicatedEntry};
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, header::CONTENT_LENGTH, service::service_fn};
    use hyper_util::rt::TokioIo;
    use model::ChunkId;
    use pki::PeerRole;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    #[test]
    fn consensus_peer_client_reuses_keepalive_mtls_connection_across_rpcs() -> Result<()> {
        let pair = crate::tests::mtls_pair(
            "consensus-keepalive-test",
            PeerRole::Controller,
            PeerRole::Controller,
        )?;
        let acceptor =
            pki::tls::server_with_client_auth(&pair.srv_cert, &pair.srv_key, &pair.ca_pem, true)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let accepts = Arc::new(AtomicUsize::new(0));
        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&accepts);
        let calls_c = Arc::clone(&rpc_calls);
        let port = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let (stream, _) = streaming::net::accept_resilient(&listener).await;
                    accepts_c.fetch_add(1, Ordering::SeqCst);
                    let acc = acceptor.clone();
                    let calls = Arc::clone(&calls_c);
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(stream).await {
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let calls = Arc::clone(&calls);
                                async move {
                                    let path = req.uri().path().to_owned();
                                    let _ = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map_err(std::io::Error::other)?;
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    let (status, body) = match path.as_str() {
                                        "/v1/ctrl/consensus/vote" => (
                                            200,
                                            serde_json::to_vec(&VoteReply {
                                                term: AuthorityTerm(3),
                                                granted: true,
                                            })
                                            .unwrap(),
                                        ),
                                        "/v1/ctrl/consensus/heartbeat" => (
                                            200,
                                            serde_json::to_vec(&ConsensusHeartbeatReply {
                                                term: AuthorityTerm(3),
                                                durable_order: 42,
                                                durable_term: AuthorityTerm(3),
                                            })
                                            .unwrap(),
                                        ),
                                        "/v1/ctrl/consensus/replicate" => (
                                            200,
                                            serde_json::to_vec(&ReplicateReply::Accepted {
                                                term: AuthorityTerm(3),
                                                durable_order: 43,
                                            })
                                            .unwrap(),
                                        ),
                                        _ => (404, b"{}".to_vec()),
                                    };
                                    Response::builder()
                                        .status(status)
                                        .header(CONTENT_LENGTH, body.len().to_string())
                                        .body(Full::new(Bytes::from(body)))
                                        .map_err(std::io::Error::other)
                                }
                            });
                            let _ = crate::http_server::hardened_http1_builder()
                                .keep_alive(true)
                                .serve_connection(TokioIo::new(tls), svc)
                                .await;
                        }
                    });
                }
            });
            port
        });

        let origin = format!("https://127.0.0.1:{port}");
        let timeout = Duration::from_secs(5);
        let client = ConsensusPeerClient::new(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?;

        let gid = ReplicaGroupId([7u8; 16]);
        let rid = ReplicaId([1u8; 16]);
        let vote = client.request_vote(
            &origin,
            &VoteRequest {
                group: gid,
                term: AuthorityTerm(3),
                candidate: rid,
                last_order: 0,
                last_term: AuthorityTerm::ZERO,
            },
            timeout,
        )?;
        assert_eq!(vote.term, AuthorityTerm(3));
        assert!(vote.granted);

        for _ in 0..4 {
            let hb = client.consensus_heartbeat(
                &origin,
                &ConsensusHeartbeat {
                    group: gid,
                    term: AuthorityTerm(3),
                    leader: rid,
                    leader_commit: 42,
                    leader_commit_term: AuthorityTerm(3),
                    leader_addr: origin.clone(),
                },
                timeout,
            )?;
            assert_eq!(hb.durable_order, 42);
        }

        let payload = Bytes::from_static(b"entry-payload");
        let rep = client.replicate_batch(
            &origin,
            &ReplicatedBatch {
                group: gid,
                term: AuthorityTerm(3),
                leader: rid,
                prev_order: 42,
                prev_term: AuthorityTerm(3),
                entry_term: AuthorityTerm(3),
                leader_commit: 42,
                entries: vec![ReplicatedEntry {
                    order: 43,
                    epoch: 3,
                    origin_incarnation: [9u8; 16],
                    origin_sequence: 1,
                    mutation: vec![1, 2, 3],
                    payload_hash: ChunkId::from_bytes(&payload),
                    payload,
                }],
            },
            timeout,
        )?;
        assert_eq!(
            rep,
            ReplicateReply::Accepted {
                term: AuthorityTerm(3),
                durable_order: 43,
            }
        );

        assert_eq!(rpc_calls.load(Ordering::SeqCst), 6);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "all 6 sequential consensus RPCs must reuse one keep-alive mTLS connection"
        );
        Ok(())
    }
}
