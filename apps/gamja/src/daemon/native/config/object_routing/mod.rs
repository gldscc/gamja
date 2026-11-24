//! Explicit active S3 placement. Remote owners are authenticated independently of public S3.
mod binding;
pub(crate) mod gateway;
mod routes;
#[cfg(test)]
mod tests;
mod transfer;
mod validate;

use binding::{
    BINDING_KEY, BINDING_SCOPE, Binding, FREEZE_KEY, PREPARED_COPY_KEY, dedicated_binding,
    dedicated_owner, encode_bindings, load_freeze_state, source_state,
};
pub(crate) use binding::{
    FreezeReceipt, PreparedCopyReceipt, ensure_unfrozen, freeze_source, mark_prepared_copy,
    reject_offline_object_mutation, source_freeze_receipt, validate_bindings,
    verify_owner_copy_payloads,
};
pub(crate) use transfer::{
    activate, authorize, probe_remote, transfer, verify_rebased_copy, verify_remote,
};
use validate::{MAX_DATASET, valid_path};

use super::{Settings as Native, resolve};
use contracts::{
    ObjectService,
    routing::{OwnerMap, ShardId},
    state::{MAX_ATOMIC_STATE_BYTES, StateCondition, StateMutation, StateStore},
};
use model::{ChunkId, DatasetId, Error, Result};
use node::RangeObjects;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use std::collections::BTreeMap;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use transport::{ClientConfig, ObjectClient};
use zeroize::Zeroizing;

const MAX_PEM_BYTES: usize = 128 * 1024;

type Service = Arc<dyn ObjectService>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub epoch: u64,
    #[serde(default)]
    datasets: Vec<Dataset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) pools: Vec<Placement>,
    pub(super) owner: Option<Owner>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Placement {
    pub(super) shard: u32,
    pub(super) devices: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) approval_directory: Option<PathBuf>,
    pub(super) memory_bytes: usize,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Dataset {
    dataset: u64,
    ranges: Vec<Range>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Range {
    start: String,
    shard: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reserved: bool,
    address: Option<SocketAddr>,
    token_file: Option<PathBuf>,
    tls: Option<Tls>,
}

impl Range {
    fn epoch(&self, map_epoch: u64) -> u64 {
        self.owner_epoch.unwrap_or(map_epoch)
    }

    fn connect(&self, limits: PeerLimits, map_epoch: u64) -> Result<ObjectClient> {
        let address = self
            .address
            .ok_or(Error::InvalidArgument("object owner is not remote"))?;
        let path = self
            .token_file
            .as_deref()
            .ok_or(Error::InvalidArgument("object peer token file is required"))?;
        let mut config = ClientConfig::new(address, token(path)?);
        config.timeout = limits.timeout;
        config.max_stream_bytes = config.max_stream_bytes.max(limits.max_object_bytes);
        let epoch = self.epoch(map_epoch);
        if let Some(tls) = &self.tls {
            let pem = tls.read()?;
            ObjectClient::with_tls(config, epoch, &pem.ca, &pem.certificate, &pem.key)
        } else {
            ObjectClient::with_config(config, epoch)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PeerLimits {
    timeout: Duration,
    max_object_bytes: u64,
}

impl From<&Native> for PeerLimits {
    fn from(native: &Native) -> Self {
        Self {
            timeout: rpc_timeout(native),
            max_object_bytes: native.s3.as_ref().map_or(0, |s3| s3.max_object_bytes),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owner {
    bind: SocketAddr,
    token_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transfer_public_key_file: Option<PathBuf>,
    dataset: u64,
    start: String,
    end: Option<String>,
    max_stream_bytes: Option<u64>,
    tls: Option<Tls>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Tls {
    ca_file: PathBuf,
    certificate_file: PathBuf,
    key_file: PathBuf,
}

struct Pem {
    ca: Zeroizing<Vec<u8>>,
    certificate: Zeroizing<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
}

impl Tls {
    fn valid_paths(&self) -> bool {
        [&self.ca_file, &self.certificate_file, &self.key_file]
            .into_iter()
            .all(|path| valid_path(path))
    }

    fn resolve_paths(&mut self, base: &Path) {
        for path in [
            &mut self.ca_file,
            &mut self.certificate_file,
            &mut self.key_file,
        ] {
            resolve_file(base, path);
        }
    }

    fn read(&self) -> Result<Pem> {
        Ok(Pem {
            ca: read_file(&self.ca_file, MAX_PEM_BYTES)?,
            certificate: read_file(&self.certificate_file, MAX_PEM_BYTES)?,
            key: read_file(&self.key_file, MAX_PEM_BYTES)?,
        })
    }
}

impl Settings {
    pub(super) fn bind(&self) -> Option<SocketAddr> {
        self.owner.as_ref().map(|owner| owner.bind)
    }

    pub(super) fn resolve_paths(&mut self, base: &Path) {
        for pool in &mut self.pools {
            for path in &mut pool.devices {
                resolve_file(base, path);
            }
            if let Some(path) = &mut pool.approval_directory {
                resolve_file(base, path);
            }
        }
        for range in self
            .datasets
            .iter_mut()
            .flat_map(|dataset| &mut dataset.ranges)
        {
            if let Some(path) = &mut range.token_file {
                resolve_file(base, path);
            }
            if let Some(tls) = &mut range.tls {
                tls.resolve_paths(base);
            }
        }
        if let Some(owner) = &mut self.owner {
            resolve_file(base, &mut owner.token_file);
            if let Some(path) = &mut owner.transfer_public_key_file {
                resolve_file(base, path);
            }
            if let Some(tls) = &mut owner.tls {
                tls.resolve_paths(base);
            }
        }
    }
}

fn resolve_file(base: &Path, path: &mut PathBuf) {
    if !path.as_os_str().is_empty() {
        *path = resolve(base, path);
    }
}

fn rpc_timeout(native: &Native) -> Duration {
    Duration::from_secs(native.s3.as_ref().map_or(
        native.drain_timeout_seconds.saturating_sub(2).min(30),
        |s3| s3.request_timeout_seconds,
    ))
}

fn token(path: &Path) -> Result<String> {
    let bytes = read_file(path, 258)?;
    let slice = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(&bytes);
    if !(32..=256).contains(&slice.len()) || !slice.iter().all(u8::is_ascii_graphic) {
        return Err(Error::InvalidArgument("invalid object RPC token file"));
    }
    Ok(std::str::from_utf8(slice)
        .expect("checked ASCII token")
        .to_owned())
}

fn read_file(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !fs::metadata(path).is_ok_and(|metadata| metadata.is_file()) {
        return Err(Error::InvalidArgument(
            "object RPC credentials must be regular files",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)
        .and_then(|file| file.take((maximum + 1) as u64).read_to_end(&mut bytes))
        .map_err(|_| Error::InvalidArgument("cannot read object RPC credential file"))?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(Error::InvalidArgument(
            "object RPC credential file exceeds size bounds",
        ));
    }
    Ok(bytes)
}
