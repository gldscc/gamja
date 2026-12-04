//! Multi-seed leader-redirect RPC transport, quorum failover, and single-peer consensus RPCs.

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

impl ControllerClient {
    /// Direct single-peer consensus vote RPC used between `gamja-controller` peers.
    pub fn request_vote_once(
        peer_origin: &str,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply> {
        post_single_peer_json(
            peer_origin,
            "/v1/ctrl/consensus/vote",
            ca_pem,
            cert_pem,
            key_pem,
            req,
            timeout,
        )
    }

    /// Direct single-peer consensus heartbeat RPC used between `gamja-controller` peers.
    pub fn consensus_heartbeat_once(
        peer_origin: &str,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        req: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        post_single_peer_json(
            peer_origin,
            "/v1/ctrl/consensus/heartbeat",
            ca_pem,
            cert_pem,
            key_pem,
            req,
            timeout,
        )
    }

    /// Direct single-peer controller quorum log replication RPC over `:7443` HTTPS mTLS.
    pub fn replicate_batch_once(
        peer_origin: &str,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply> {
        post_single_peer_json(
            peer_origin,
            "/v1/ctrl/consensus/replicate",
            ca_pem,
            cert_pem,
            key_pem,
            batch,
            timeout,
        )
    }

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

fn post_single_peer_json<Req: Serialize, Resp: DeserializeOwned>(
    peer_origin: &str,
    path: &str,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    req: &Req,
    timeout: Duration,
) -> Result<Resp> {
    let origin = normalize_origin(peer_origin)?;
    let http = build_mtls_http_client(ca_pem, cert_pem, key_pem)?;
    let payload = serde_json::to_vec(req).map_err(Error::backend)?;
    let resp = http.post_json(&origin, path, payload, MAX_CTRL_REPLY_BYTES, timeout)?;
    if resp.status != 200 {
        return Err(decode_domain_error(resp.status, &resp.body));
    }
    serde_json::from_slice(&resp.body)
        .map_err(|_| Error::Corruption("invalid consensus JSON reply".into()))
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
