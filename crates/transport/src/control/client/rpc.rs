//! Multi-seed leader-redirect RPC transport, quorum failover, and single-peer consensus RPCs.

use super::{ControllerClient, MAX_CTRL_REPLY_BYTES};
use crate::{bootstrap::parse_https_origin, rpc::http_ctrl::HttpCtrlClient};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, LeaderRedirect, VoteReply, VoteRequest,
    },
    replication::{ReplicateReply, ReplicatedBatch},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error: String,
}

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

    pub(crate) fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
        timeout_override: Option<Duration>,
    ) -> Result<Resp> {
        let payload = serde_json::to_vec(req).map_err(|e| Error::Backend(Box::new(e)))?;
        let (http, mut queue, base_timeout) = {
            let guard = self
                .inner
                .read()
                .map_err(|_| Error::ResourceExhausted("controller client lock poisoned".into()))?;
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
        let max_attempts = queue.len().saturating_add(3);
        let mut idx = 0usize;
        let mut last_err: Option<Error> = None;

        while idx < queue.len() && idx < max_attempts {
            let origin = queue[idx].clone();
            idx += 1;
            let resp = match http.post_json(
                &origin,
                path,
                payload.clone(),
                MAX_CTRL_REPLY_BYTES,
                timeout,
            ) {
                Ok(r) => r,
                Err(err @ Error::Corruption(_)) => return Err(err),
                Err(_) => {
                    self.clear_preferred_if(&origin);
                    last_err = Some(Error::OutcomeUnknown(format!(
                        "controller transport error reaching {origin}"
                    )));
                    continue;
                }
            };
            let status = resp.status;
            let header_leader = resp.leader_hint;
            let body = resp.body;

            if status == 200 {
                self.set_preferred(origin);
                let parsed: Resp = serde_json::from_slice(&body)
                    .map_err(|_| Error::Corruption("invalid controller JSON reply".into()))?;
                return Ok(parsed);
            }
            if status == 421 {
                self.clear_preferred_if(&origin);
                if let Some(target) = extract_redirect_target(header_leader, &body) {
                    self.set_preferred(target.clone());
                    if !queue[idx..].contains(&target) {
                        queue.insert(idx, target);
                    }
                }
                last_err = Some(decode_http_error(421, &body));
                continue;
            }
            if status == 503 {
                self.clear_preferred_if(&origin);
                last_err = Some(decode_http_error(503, &body));
                continue;
            }
            return Err(decode_http_error(status, &body));
        }

        Err(last_err.unwrap_or_else(|| {
            Error::ResourceExhausted("gamja-controller quorum unavailable".into())
        }))
    }

    fn set_preferred(&self, origin: String) {
        if let Ok(mut guard) = self.inner.write() {
            guard.preferred_leader = Some(origin);
        }
    }

    fn clear_preferred_if(&self, origin: &str) {
        if let Ok(mut guard) = self.inner.write()
            && guard.preferred_leader.as_deref() == Some(origin)
        {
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
    let payload = serde_json::to_vec(req).map_err(|e| Error::Backend(Box::new(e)))?;
    let resp = http
        .post_json(&origin, path, payload, MAX_CTRL_REPLY_BYTES, timeout)
        .map_err(|e| match e {
            Error::Corruption(_) => e,
            _ => Error::OutcomeUnknown("consensus peer unreachable".into()),
        })?;
    if resp.status != 200 {
        return Err(decode_http_error(resp.status, &resp.body));
    }
    serde_json::from_slice(&resp.body)
        .map_err(|_| Error::Corruption("invalid consensus JSON reply".into()))
}

pub(super) fn build_mtls_http_client(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<HttpCtrlClient> {
    let tls = crate::tls::client(ca_pem, cert_pem, key_pem)?;
    Ok(HttpCtrlClient::new(tls.http_config))
}

pub(super) fn normalize_seeds(seeds: &[String]) -> Result<Vec<String>> {
    if seeds.is_empty() {
        return Err(Error::InvalidArgument(
            "controller client requires at least one seed URL",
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
            "controller seed URL must use https://",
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

pub(super) fn decode_http_error(status: u16, body: &[u8]) -> Error {
    let message = serde_json::from_slice::<ErrorEnvelope>(body)
        .ok()
        .map(|e| e.error)
        .filter(|m| !m.is_empty())
        .or_else(|| {
            serde_json::from_slice::<LeaderRedirect>(body)
                .ok()
                .map(|r| r.message)
                .filter(|m| !m.is_empty())
        })
        .unwrap_or_else(|| format!("controller returned HTTP {status}"));
    match status {
        401 | 403 => Error::Unauthorized,
        400 => Error::InvalidArgument("controller rejected invalid request"),
        404 => Error::NotFound,
        409 => Error::Conflict(message),
        421 | 503 => Error::ResourceExhausted(message),
        _ => Error::Backend(Box::new(std::io::Error::other(message))),
    }
}
