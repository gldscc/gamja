//! Off-path admission for placement and writer changes, plus Slice 5B `ControllerClient`
//! for `gamja-controller:7443` multi-seed quorum HA, enrollment, discovery, tokens, and audit.
use crate::{
    ServerConfig, ServerHandle,
    bootstrap::{parse_https_origin, pinned_https_post_json},
    client::Connection,
    pki::{
        GeneratedKeypair, JoinToken, enroll_pop_message, extract_peer_principal_from_pem,
        generate_keypair_and_pop, renew_pop_message,
    },
    rpc::http_ctrl::HttpCtrlClient,
    wire::{Decoder, Encoder},
};
use contracts::{
    controller::{
        AdminOpReply, AdminOpRequest, AggregatedLivenessReport, AuditListReply, AuditListRequest,
        ClusterMapEpoch, ClusterSnapshot, ConsensusHeartbeat, ConsensusHeartbeatReply,
        DiscoverReply, DiscoverRequest, DrainNodeReply, DrainNodeRequest, EnrollReply,
        EnrollRequest, ForceRecoverReply, ForceRecoverRequest, HeartbeatReply, HeartbeatRequest,
        IssuedJoinToken, JoinTokenSpec, JoinTokenSummary, LeaderRedirect, PlacementPolicyRecord,
        RenewReply, RenewRequest, RevokeJoinTokenRequest, TreePosition, VoteReply, VoteRequest,
        WatchTopologyDeltaReply, WatchTopologyDeltaRequest, validate_node_id,
    },
    events::CloudEvent,
    replication::{
        AuthorityTerm, AutoSchemeResolution, ErasurePolicy, ReplicaGroupId, ReplicaId,
        ReplicateReply, ReplicatedBatch,
    },
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use zeroize::Zeroizing;

pub use crate::control_ops::{
    HookDlqReplayRequest, HookIdRequest, OutboxListRequest, TelemetryQueryRequest,
    UpgradeTargetRequest,
};
pub use crate::control_tables::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DeleteTableRequest, DescribeTableReply,
    DescribeTableRequest, ListTablesReply, ListTablesRequest, SplitPartitionReply,
    SplitPartitionRequest, TableDirectoryRequest,
};

pub(crate) const PATH: &str = "/v1/control";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub pool: [u8; 16],
    pub address: SocketAddr,
    pub epoch: u64,
    pub dataset: u64,
    pub start: String,
    pub end: Option<String>,
}

impl Owner {
    pub fn validate(&self) -> Result<()> {
        if self.pool == [0; 16]
            || self.address.port() == 0
            || self.address.ip().is_unspecified()
            || self.address.ip().is_multicast()
            || self.epoch == 0
            || self.dataset >= (1 << 63)
            || self.start.len() > 1024
            || self
                .end
                .as_ref()
                .is_some_and(|end| end <= &self.start || end.len() > 1024)
        {
            return Err(Error::InvalidArgument(
                "invalid storage owner identity or scope",
            ));
        }
        Ok(())
    }
}
pub fn owner_proof(
    pool: [u8; 16],
    dataset: u64,
    epoch: u64,
    start: &str,
    end: Option<&str>,
) -> Result<[u8; 32]> {
    let mut bytes = Encoder::request(1);
    bytes.fixed(&pool);
    bytes.u64(dataset);
    bytes.u64(epoch);
    bytes.string(start)?;
    bytes.optional_string(end)?;
    Ok(ChunkId::from_bytes(&bytes.finish()?).0)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Placement {
    pub gateway_pool: [u8; 16],
    pub shard: u32,
    pub owner: Owner,
}

impl Placement {
    pub fn validate(&self) -> Result<()> {
        if self.gateway_pool == [0; 16]
            || self.gateway_pool == self.owner.pool
            || self.shard >= 65536
        {
            return Err(Error::InvalidArgument("invalid gateway Pool or shard"));
        }
        self.owner.validate()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Probe,
    Register { owner: Owner, admin: String },
    Place { placement: Placement, admin: String },
    Authorize { placement: Placement },
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSettings {
    pub address: String,
    pub token_file: PathBuf,
    pub tls: Option<TlsFiles>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub ca_file: PathBuf,
    pub certificate_file: PathBuf,
    pub key_file: PathBuf,
}

impl TlsFiles {
    fn read(&self) -> Result<[Zeroizing<Vec<u8>>; 3]> {
        Ok([
            read_file(&self.ca_file, 128 * 1024)?,
            read_file(&self.certificate_file, 128 * 1024)?,
            read_file(&self.key_file, 128 * 1024)?,
        ])
    }
}

pub struct Client(Connection);

impl Client {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_file(path, 16 * 1024)?;
        let config: ClientSettings = serde_json::from_slice(&bytes)
            .map_err(|_| Error::InvalidArgument("invalid control client configuration"))?;
        Self::connect(&config)
    }

    pub fn connect(settings: &ClientSettings) -> Result<Self> {
        let token = read_token(&settings.token_file)?;
        let tls = settings.tls.as_ref().map(TlsFiles::read).transpose()?;
        let tls = tls
            .as_ref()
            .map(|[ca, cert, key]| crate::tls::client(ca, cert, key))
            .transpose()?;
        Ok(Self(Connection::control(&settings.address, token, tls)?))
    }

    pub fn call(&self, request: &Request) -> Result<()> {
        let bytes = serde_json::to_vec(request).map_err(|e| Error::Backend(Box::new(e)))?;
        let mut encoder = Encoder::request(1);
        encoder.metadata(&bytes)?;
        self.0.message(PATH, encoder, |_| Ok(()))
    }
}

pub(crate) type Handler = dyn Fn(Request) -> Result<()> + Send + Sync;

pub fn start(
    config: ServerConfig,
    tls: Option<&TlsFiles>,
    handler: Arc<Handler>,
) -> Result<ServerHandle> {
    let tls = tls.map(TlsFiles::read).transpose()?;
    let tls = tls
        .as_ref()
        .map(|[ca, cert, key]| crate::tls::server(cert, key, ca))
        .transpose()?;
    if tls.is_none() && !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback control RPC requires mTLS",
        ));
    }
    crate::server::start_control(config, tls, handler)
}

pub(crate) fn dispatch(bytes: &[u8], handler: &Handler) -> Result<Vec<u8>> {
    let (command, mut decoder) = Decoder::request(bytes)?;
    if command != 1 {
        return Err(Error::InvalidArgument("unsupported control RPC"));
    }
    let request = serde_json::from_slice(&decoder.metadata()?)
        .map_err(|_| Error::InvalidArgument("invalid control RPC"))?;
    decoder.finish()?;
    handler(request)?;
    Encoder::response().finish()
}

pub fn read_token(path: &Path) -> Result<String> {
    let bytes = read_file(path, 258)?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid control token"))?
        .trim_end_matches(['\r', '\n']);
    crate::server::auth::validate_token(token)?;
    Ok(token.to_owned())
}

pub fn read_file(path: &Path, bound: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    if !path.is_absolute() {
        return Err(Error::InvalidArgument(
            "control configuration paths must be absolute",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::InvalidArgument(
            "control input must be a regular file",
        ));
    }
    file.take((bound + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > bound {
        return Err(Error::InvalidArgument("control file exceeds size limit"));
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Slice 5B: Multi-Seed `gamja-controller:7443` mTLS Client with Leader Redirect
// ---------------------------------------------------------------------------

const MAX_CTRL_REPLY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_CTRL_TIMEOUT: Duration = Duration::from_secs(5);

/// Controller acknowledgment for tree-aggregated `POST /v1/ctrl/liveness-delta`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivenessDeltaReply {
    pub revision: u64,
    pub epoch: u64,
    pub accepted_alive: usize,
    pub transitions_committed: usize,
}

/// Per-group RPO=0 self-promotion summary reported by surviving agents after `ClusterMapEpoch` advance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPromotionResult {
    pub group_id: ReplicaGroupId,
    pub new_leader: ReplicaId,
    pub term: AuthorityTerm,
    pub durable_order: u64,
    #[serde(default)]
    pub surviving_members: Vec<ReplicaId>,
}

impl GroupPromotionResult {
    pub fn validate(&self) -> Result<()> {
        self.group_id.validate()?;
        self.new_leader.validate()?;
        self.term.validate()?;
        for member in &self.surviving_members {
            member.validate()?;
        }
        Ok(())
    }
}

/// Batch promotion audit submission (`POST /v1/ctrl/promotion-audit`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionAuditRequest {
    pub epoch: u64,
    pub reporter_node_id: String,
    #[serde(default)]
    pub promotions: Vec<GroupPromotionResult>,
    #[serde(default)]
    pub reported_at_ms: u64,
}

impl PromotionAuditRequest {
    pub fn validate(&self) -> Result<()> {
        if self.epoch == 0 {
            return Err(Error::InvalidArgument(
                "promotion audit epoch must be nonzero",
            ));
        }
        validate_node_id(&self.reporter_node_id)?;
        if self.promotions.len() > 4096 {
            return Err(Error::InvalidArgument(
                "promotion audit batch exceeds 4096 groups",
            ));
        }
        for promotion in &self.promotions {
            promotion.validate()?;
        }
        Ok(())
    }
}

/// Controller acknowledgment for `POST /v1/ctrl/promotion-audit`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionAuditReply {
    pub revision: u64,
    pub epoch: u64,
    pub recorded_promotions: usize,
    pub audit_seq: u64,
}

/// Zero-knob `ErasurePolicy::Auto` resolution status (`POST /v1/ctrl/erasure-status`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureStatusReply {
    pub healthy_nodes: usize,
    pub policy: ErasurePolicy,
    pub resolution: AutoSchemeResolution,
    pub active_policy_id: String,
}

/// Request for `k = 32` deterministic tree position metadata (`POST /v1/ctrl/tree-position`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreePositionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

/// Reply containing deterministic `k = 32` tree routing and current `ClusterMapEpoch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreePositionReply {
    pub epoch: u64,
    pub revision: u64,
    pub cluster_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<TreePosition>,
    pub cluster_map_epoch: ClusterMapEpoch,
}

/// Selector for `POST /v1/ctrl/placement-policy/get`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicyGetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error: String,
}

struct ControllerClientInner {
    seeds: Vec<String>,
    preferred_leader: Option<String>,
    http: HttpCtrlClient,
    spiffe_uri: Option<String>,
    timeout: Duration,
}

/// Thread-safe, multi-seed mTLS client for `gamja-controller:7443`.
///
/// Automatically follows HTTP `421` [`LeaderRedirect`] hints and fails over across configured
/// controller seeds on transport error or `503` (failing closed if quorum is lost everywhere).
#[derive(Clone)]
pub struct ControllerClient {
    inner: Arc<RwLock<ControllerClientInner>>,
}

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

    pub fn discover(&self, request: &DiscoverRequest) -> Result<DiscoverReply> {
        request.validate()?;
        let extra = Duration::from_millis(request.wait_timeout_ms.saturating_add(5_000));
        self.post_json("/v1/ctrl/discover", request, Some(extra))
    }

    pub fn heartbeat(&self, request: &HeartbeatRequest) -> Result<HeartbeatReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/heartbeat", request, None)
    }

    pub fn cluster_snapshot(&self) -> Result<ClusterSnapshot> {
        self.post_json("/v1/ctrl/cluster/snapshot", &serde_json::json!({}), None)
    }

    pub fn issue_join_token(&self, spec: &JoinTokenSpec) -> Result<IssuedJoinToken> {
        spec.validate()?;
        self.post_json("/v1/ctrl/tokens/issue", spec, None)
    }

    pub fn list_join_tokens(&self) -> Result<Vec<JoinTokenSummary>> {
        self.post_json("/v1/ctrl/tokens/list", &serde_json::json!({}), None)
    }

    pub fn revoke_join_token(&self, token_id: [u8; 16]) -> Result<()> {
        let req = RevokeJoinTokenRequest { token_id };
        req.validate()?;
        let _: serde_json::Value = self.post_json("/v1/ctrl/tokens/revoke", &req, None)?;
        Ok(())
    }

    pub fn list_audit(&self, request: &AuditListRequest) -> Result<AuditListReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/audit", request, None)
    }

    pub fn admin_execute(&self, request: &AdminOpRequest) -> Result<AdminOpReply> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/admin/execute",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn force_recover(&self, request: &ForceRecoverRequest) -> Result<ForceRecoverReply> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/admin/force-recover",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn register_owner(&self, owner: &Owner) -> Result<()> {
        owner.validate()?;
        let _: serde_json::Value = self.post_json("/v1/owners", owner, None)?;
        Ok(())
    }

    pub fn create_placement(&self, placement: &Placement) -> Result<()> {
        placement.validate()?;
        let _: serde_json::Value = self.post_json("/v1/placements", placement, None)?;
        Ok(())
    }

    pub fn authorize_placement(&self, placement: &Placement) -> Result<()> {
        placement.validate()?;
        let _: serde_json::Value = self.post_json("/v1/authorize", placement, None)?;
        Ok(())
    }

    pub fn watch_topology_delta(
        &self,
        request: &WatchTopologyDeltaRequest,
    ) -> Result<WatchTopologyDeltaReply> {
        request.validate()?;
        let extra = Duration::from_millis(request.wait_timeout_ms.saturating_add(5_000));
        self.post_json("/v1/ctrl/watch-delta", request, Some(extra))
    }

    pub fn report_liveness_delta(
        &self,
        request: &AggregatedLivenessReport,
    ) -> Result<LivenessDeltaReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/liveness-delta", request, None)
    }

    pub fn advance_drain(&self, request: &DrainNodeRequest) -> Result<DrainNodeReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/drain", request, Some(Duration::from_secs(30)))
    }

    pub fn get_erasure_status(&self) -> Result<ErasureStatusReply> {
        self.post_json("/v1/ctrl/erasure-status", &serde_json::json!({}), None)
    }

    pub fn upsert_placement_policy(
        &self,
        policy: &PlacementPolicyRecord,
    ) -> Result<PlacementPolicyRecord> {
        policy.validate()?;
        self.post_json("/v1/ctrl/placement-policy", policy, None)
    }

    pub fn get_placement_policy(&self, policy_id: Option<&str>) -> Result<PlacementPolicyRecord> {
        let req = PlacementPolicyGetRequest {
            policy_id: policy_id.map(str::to_owned),
        };
        self.post_json("/v1/ctrl/placement-policy/get", &req, None)
    }

    pub fn report_promotion_audit(
        &self,
        request: &PromotionAuditRequest,
    ) -> Result<PromotionAuditReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/promotion-audit", request, None)
    }

    pub fn tree_position(&self, node_id: Option<&str>) -> Result<TreePositionReply> {
        if let Some(id) = node_id {
            validate_node_id(id)?;
        }
        let req = TreePositionRequest {
            node_id: node_id.map(str::to_owned),
        };
        self.post_json("/v1/ctrl/tree-position", &req, None)
    }

    pub fn list_events(&self) -> Result<Vec<CloudEvent>> {
        self.post_json("/v1/ctrl/events", &serde_json::json!({}), None)
    }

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

fn build_mtls_http_client(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<HttpCtrlClient> {
    let tls = crate::tls::client(ca_pem, cert_pem, key_pem)?;
    Ok(HttpCtrlClient::new(tls.http_config))
}

fn normalize_seeds(seeds: &[String]) -> Result<Vec<String>> {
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

fn extract_redirect_target(header_leader: Option<String>, body: &[u8]) -> Option<String> {
    if let Ok(redirect) = serde_json::from_slice::<LeaderRedirect>(body)
        && let Some(addr) = redirect.leader_addr
        && let Ok(norm) = normalize_origin(&addr)
    {
        return Some(norm);
    }
    header_leader.and_then(|h| normalize_origin(&h).ok())
}

fn decode_http_error(status: u16, body: &[u8]) -> Error {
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
