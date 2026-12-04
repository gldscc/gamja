//! Off-path control DTOs for owner admission, placement, and `gamja-controller:7443`.

use crate::wire::Encoder;
use contracts::{
    controller::validate_node_id,
    replication::{AuthorityTerm, AutoSchemeResolution, ErasurePolicy, ReplicaGroupId, ReplicaId},
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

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
                "invalid storage owner identity or scope".into(),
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
            return Err(Error::InvalidArgument(
                "invalid gateway Pool or shard".into(),
            ));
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
    pub(super) fn read(&self) -> Result<[Zeroizing<Vec<u8>>; 3]> {
        use contracts::validation::MAX_PEM_BYTES;
        Ok([
            read_file(&self.ca_file, MAX_PEM_BYTES)?,
            read_file(&self.certificate_file, MAX_PEM_BYTES)?,
            read_file(&self.key_file, MAX_PEM_BYTES)?,
        ])
    }
}

pub fn read_token(path: &Path) -> Result<String> {
    let bytes = read_file(path, 258)?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid control token".into()))?
        .trim_end_matches(['\r', '\n']);
    crate::server::auth::validate_token(token)?;
    Ok(token.to_owned())
}

pub fn read_file(path: &Path, bound: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    if !path.is_absolute() {
        return Err(Error::InvalidArgument(
            "control configuration paths must be absolute".into(),
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::InvalidArgument(
            "control input must be a regular file".into(),
        ));
    }
    file.take((bound + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > bound {
        return Err(Error::InvalidArgument(
            "control file exceeds size limit".into(),
        ));
    }
    Ok(bytes)
}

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
                "promotion audit epoch must be nonzero".into(),
            ));
        }
        validate_node_id(&self.reporter_node_id)?;
        if self.promotions.len() > 4096 {
            return Err(Error::InvalidArgument(
                "promotion audit batch exceeds 4096 groups".into(),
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
    pub position: Option<contracts::controller::TreePosition>,
    pub cluster_map_epoch: contracts::controller::ClusterMapEpoch,
}

/// Selector for `POST /v1/ctrl/placement-policy/get`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicyGetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
}
