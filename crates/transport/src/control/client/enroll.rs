//! Enrollment, mTLS connection lifecycle, timeout configuration, and certificate renewal.

use super::{
    ControllerClient, ControllerClientInner, DEFAULT_CTRL_TIMEOUT,
    rpc::{build_mtls_http_client, decode_http_error, extract_redirect_target, normalize_seeds},
};
use crate::{
    bootstrap::pinned_https_post_json,
    control::types::read_file,
    pki::{
        GeneratedKeypair, JoinToken, enroll_pop_message, extract_peer_principal_from_pem,
        generate_keypair_and_pop, renew_pop_message,
    },
};
use contracts::controller::{EnrollReply, EnrollRequest, RenewReply, RenewRequest};
use model::{Error, Result};
use std::{
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

impl ControllerClient {
    /// First-boot enrollment over pinned-CA TLS (`POST /v1/ctrl/enroll`).
    ///
    /// Generates an ECDSA P-256 keypair locally (private key never leaves this node), signs
    /// the enrollment Proof-of-Possession, and validates the controller certificate chain strictly
    /// against `token.ca_sha256_pin` using [`crate::bootstrap::PinnedCaVerifier`].
    pub fn enroll_with_token(
        seeds: &[String],
        token: &JoinToken,
        node_id: &str,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
    ) -> Result<(EnrollReply, GeneratedKeypair)> {
        let seeds = normalize_seeds(seeds)?;
        let secret_hash = token.secret_hash();
        let keypair =
            generate_keypair_and_pop(|pk| enroll_pop_message(&token.token_id, &secret_hash, pk))?;
        let req = EnrollRequest {
            token_id: token.token_id,
            secret: token.secret,
            node_id: node_id.to_owned(),
            dns_names,
            ip_addrs,
            pubkey_sec1: keypair.pubkey_sec1.clone(),
            pop_signature: keypair.pop_signature.clone(),
        };
        req.validate()?;
        let body = serde_json::to_vec(&req).map_err(|e| Error::Backend(Box::new(e)))?;

        let max_attempts = seeds.len().saturating_add(3);
        let mut queue: Vec<String> = seeds;
        let mut last_err: Option<Error> = None;
        let mut idx = 0usize;

        while idx < queue.len() && idx < max_attempts {
            let origin = queue[idx].clone();
            idx += 1;
            match pinned_https_post_json(
                &origin,
                "/v1/ctrl/enroll",
                token.ca_sha256_pin,
                &body,
                DEFAULT_CTRL_TIMEOUT,
            ) {
                Ok((200, _, resp_body)) => {
                    let reply: EnrollReply = serde_json::from_slice(&resp_body)
                        .map_err(|_| Error::Corruption("invalid EnrollReply JSON".into()))?;
                    return Ok((reply, keypair));
                }
                Ok((421, header_leader, resp_body)) => {
                    let redirect_target = extract_redirect_target(header_leader, &resp_body);
                    if let Some(target) = redirect_target
                        && !queue[idx..].contains(&target)
                    {
                        queue.insert(idx, target);
                    }
                    last_err = Some(Error::ResourceExhausted(
                        "controller follower redirected enrollment".into(),
                    ));
                }
                Ok((503, _, resp_body)) => {
                    last_err = Some(decode_http_error(503, &resp_body));
                }
                Ok((status, _, resp_body)) => {
                    return Err(decode_http_error(status, &resp_body));
                }
                Err(Error::Unauthorized) => {
                    // Cryptographic pin/TLS mismatch MUST fail closed immediately without masking.
                    return Err(Error::Unauthorized);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            Error::ResourceExhausted("no gamja-controller leader reachable for enrollment".into())
        }))
    }

    /// Connect to one or more `gamja-controller:7443` seeds using mTLS credentials.
    pub fn connect_mtls(
        seeds: Vec<String>,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<Self> {
        let seeds = normalize_seeds(&seeds)?;
        let timeout = DEFAULT_CTRL_TIMEOUT;
        let http = build_mtls_http_client(ca_pem, cert_pem, key_pem)?;
        let spiffe_uri = extract_peer_principal_from_pem(cert_pem)
            .ok()
            .and_then(|p| p.role.spiffe_uri(&p.node_id).ok());
        Ok(Self {
            inner: Arc::new(RwLock::new(ControllerClientInner {
                seeds,
                preferred_leader: None,
                http,
                spiffe_uri,
                timeout,
            })),
        })
    }

    /// Connect using persisted `{ca.crt, tls.crt, tls.key}` inside `pki_dir`.
    pub fn connect_mtls_files(seeds: Vec<String>, pki_dir: &Path) -> Result<Self> {
        let ca = read_file(&pki_dir.join("ca.crt"), 128 * 1024)?;
        let cert = read_file(&pki_dir.join("tls.crt"), 128 * 1024)?;
        let key = read_file(&pki_dir.join("tls.key"), 128 * 1024)?;
        Self::connect_mtls(seeds, &ca, &cert, &key)
    }

    /// Configure the per-RPC timeout for non-long-poll requests.
    pub fn with_timeout(&self, timeout: Duration) -> Result<()> {
        if timeout.is_zero() {
            return Err(Error::InvalidArgument(
                "controller client timeout must be > 0",
            ));
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::ResourceExhausted("controller client lock poisoned".into()))?;
        guard.timeout = timeout;
        Ok(())
    }

    /// Atomically replace mTLS client credentials after live certificate renewal.
    pub fn reload_tls(&self, ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let next_http = build_mtls_http_client(ca_pem, cert_pem, key_pem)?;
        let spiffe_uri = extract_peer_principal_from_pem(cert_pem)
            .ok()
            .and_then(|p| p.role.spiffe_uri(&p.node_id).ok());
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::ResourceExhausted("controller client lock poisoned".into()))?;
        guard.http = next_http;
        guard.spiffe_uri = spiffe_uri;
        Ok(())
    }

    /// Renew this workload's mTLS certificate with a freshly generated local P-256 keypair + PoP.
    pub fn renew(
        &self,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
    ) -> Result<(RenewReply, GeneratedKeypair)> {
        let spiffe_uri = self
            .inner
            .read()
            .map_err(|_| Error::ResourceExhausted("controller client lock poisoned".into()))?
            .spiffe_uri
            .clone()
            .ok_or(Error::InvalidArgument(
                "client certificate lacks SPIFFE URI SAN required for renewal",
            ))?;
        let keypair = generate_keypair_and_pop(|pk| renew_pop_message(&spiffe_uri, pk))?;
        let req = RenewRequest {
            dns_names,
            ip_addrs,
            pubkey_sec1: keypair.pubkey_sec1.clone(),
            pop_signature: keypair.pop_signature.clone(),
        };
        req.validate()?;
        let reply: RenewReply = self.post_json("/v1/ctrl/renew", &req, None)?;
        Ok((reply, keypair))
    }
}
