//! Execute protocol-specific owner transfers from an explicit inventory and approval.
use crate::block_rpc::identity;
use crate::daemon::native;
use contracts::{
    block::VolumeId,
    routing::{OwnerEpoch, ShardId},
};
use model::{DatasetId, Error, Result};
use placement::{Owner, StorageKind, UnitId, plan_file};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};

const MAX_APPROVAL_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    revision: u64,
    moves: Vec<Binding>,
    #[serde(default)]
    backing_devices: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    retire_s3_endpoints: Vec<RetireEndpoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireEndpoint {
    gateway_socket: PathBuf,
    address: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    id: UnitId,
    source: Option<Owner>,
    destination: Option<Owner>,
    source_config: Option<PathBuf>,
    target_config: PathBuf,
    s3: Option<S3Approval>,
    s3_new: Option<S3Enrollment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S3Approval {
    gateway_socket: PathBuf,
    authorization: PathBuf,
    source_public_key: PathBuf,
    target_address: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S3Enrollment {
    gateway_socket: PathBuf,
    dataset: u64,
    target_address: SocketAddr,
}

enum Resource {
    Block(ShardId, VolumeId, OwnerEpoch),
    Files(DatasetId, placement::PublishedOwner),
    Object(PathBuf, native::ObjectRouteChange),
    NewBlock(ShardId, VolumeId, OwnerEpoch, u64),
    NewFiles(DatasetId),
    NewObject(PathBuf, native::ObjectBucketEnrollment),
}

pub(super) fn execute(inventory: &Path, approval: &Path, allow_enroll: bool) -> Result<()> {
    let plan = plan_file(inventory)?;
    let approval_path = approval.canonicalize()?;
    if !std::fs::metadata(&approval_path)?.is_file() {
        return Err(Error::InvalidArgument(
            "move approval must be a regular file",
        ));
    }
    let mut contents = Vec::new();
    File::open(&approval_path)?
        .take((MAX_APPROVAL_BYTES + 1) as u64)
        .read_to_end(&mut contents)?;
    if contents.len() > MAX_APPROVAL_BYTES {
        return Err(Error::InvalidArgument("move approval exceeds 1 MiB"));
    }
    let approval: Approval = serde_json::from_slice(&contents)
        .map_err(|_| Error::InvalidArgument("invalid move approval JSON"))?;
    if approval.revision != plan.revision || approval.moves.len() != plan.changes.len() {
        return Err(Error::Conflict(
            "move approval does not match the placement revision and scope".into(),
        ));
    }
    let root = approval_path
        .parent()
        .ok_or(Error::InvalidArgument("move approval has no directory"))?;
    if approval.retire_s3_endpoints.len() > 128
        || approval
            .retire_s3_endpoints
            .iter()
            .any(|endpoint| endpoint.address.port() == 0)
    {
        return Err(Error::InvalidArgument(
            "invalid S3 endpoint retirement list",
        ));
    }
    let mut bindings = BTreeMap::new();
    for binding in approval.moves {
        if bindings.insert(binding.id.clone(), binding).is_some() {
            return Err(Error::InvalidArgument("duplicate move approval"));
        }
    }

    let mut actions = Vec::with_capacity(plan.changes.len());
    for change in plan.changes {
        let source = change.source;
        let target_pool = identity(&change.target.pool)?;
        let source_pool = source
            .as_ref()
            .map(|source| identity(&source.pool))
            .transpose()?;
        let pools = [source_pool.unwrap_or(target_pool), target_pool];
        let binding = bindings.remove(&change.id).ok_or(Error::InvalidArgument(
            "move is missing exact configuration approval",
        ))?;
        if (plan.growth
            || change.store_scoped
            || binding.destination.is_some()
            || binding.source.is_some())
            && (binding.source != source || binding.destination.as_ref() != Some(&change.target))
        {
            return Err(Error::Conflict(
                "move approval does not match the exact source and successor binding".into(),
            ));
        }
        if change.store_scoped && change.id.kind == StorageKind::ObjectRange && source.is_some() {
            return Err(Error::InvalidArgument(
                "Store-scoped S3 relocation requires verified destination Store identity",
            ));
        }
        let backing = change.store_scoped.then(|| {
            [
                &plan.backing_devices[&source.as_ref().expect("Store move has a source").pool],
                &plan.backing_devices[&change.target.pool],
            ]
        });
        let source_cfg = binding.source_config.map(|path| root.join(path));
        let target_cfg = root.join(binding.target_config);
        let resource = match (change.id.kind, source, binding.s3, binding.s3_new) {
            (StorageKind::BlockStripe, Some(source), None, None) => Resource::Block(
                ShardId(change.id.shard),
                VolumeId(identity(&change.id.resource)?),
                OwnerEpoch(source.epoch),
            ),
            (StorageKind::BlockStripe, None, None, None)
                if source_cfg.is_none() && allow_enroll =>
            {
                if !change
                    .bytes
                    .is_multiple_of(contracts::block::SECTOR_BYTES as u64)
                {
                    return Err(Error::InvalidArgument(
                        "planned Block capacity must be sector aligned",
                    ));
                }
                Resource::NewBlock(
                    ShardId(change.id.shard),
                    VolumeId(identity(&change.id.resource)?),
                    OwnerEpoch(change.target.epoch),
                    change.bytes,
                )
            }
            (StorageKind::Filesystem, Some(source), None, None) if change.id.shard == 0 => {
                let publication = placement::PublishedOwner::new(pools[0], source.epoch, pools[1])?;
                if publication.epoch != change.target.epoch {
                    return Err(Error::Conflict(
                        "planned Files successor epoch is invalid".into(),
                    ));
                }
                Resource::Files(
                    DatasetId(change.id.resource.parse().map_err(|_| {
                        Error::InvalidArgument("NFS move requires a numeric dataset ID")
                    })?),
                    publication,
                )
            }
            (StorageKind::Filesystem, None, None, None)
                if change.id.shard == 0 && source_cfg.is_none() && allow_enroll =>
            {
                Resource::NewFiles(DatasetId(change.id.resource.parse().map_err(|_| {
                    Error::InvalidArgument("NFS enrollment requires a numeric dataset ID")
                })?))
            }
            (StorageKind::ObjectRange, Some(source), Some(approval), None)
                if source_cfg.is_none() =>
            {
                let target_address = approval.target_address;
                let authorization = root.join(approval.authorization);
                let source_public_key = root.join(approval.source_public_key);
                if target_address.port() == 0
                    || !authorization.is_file()
                    || !source_public_key.is_file()
                {
                    return Err(Error::InvalidArgument(
                        "S3 move requires the endpoint and signed activation files",
                    ));
                }
                Resource::Object(
                    root.join(approval.gateway_socket),
                    native::ObjectRouteChange {
                        candidate: target_cfg.clone(),
                        dataset: change.id.resource.parse().map_err(|_| {
                            Error::InvalidArgument("S3 move requires a numeric dataset ID")
                        })?,
                        shard: change.id.shard,
                        authorization,
                        source_public_key,
                        expected: Some(native::ObjectRouteExpectation {
                            source_pool: pools[0],
                            source_epoch: source.epoch,
                            target_address,
                        }),
                    },
                )
            }
            (StorageKind::ObjectRange, None, None, Some(approval))
                if source_cfg.is_none() && allow_enroll =>
            {
                Resource::NewObject(
                    root.join(approval.gateway_socket),
                    native::ObjectBucketEnrollment {
                        candidate: target_cfg.clone(),
                        bucket: change.id.resource.clone(),
                        dataset: approval.dataset,
                        shard: change.id.shard,
                        pool: target_pool,
                        epoch: change.target.epoch,
                        address: approval.target_address,
                    },
                )
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "move approval must match the Block, root NFS or signed S3 protocol",
                ));
            }
        };
        if !target_cfg.is_file()
            || (matches!(resource, Resource::Block(..) | Resource::Files(..))
                && !source_cfg.as_ref().is_some_and(|path| path.is_file()))
        {
            return Err(Error::InvalidArgument(
                "approved move configurations must exist",
            ));
        }
        actions.push((change.id, resource, pools, backing, source_cfg, target_cfg));
    }
    if approval.backing_devices != plan.backing_devices {
        return Err(Error::Conflict(
            "move approval does not match the planned Store backing devices".into(),
        ));
    }

    for (id, resource, pools, backing, source, target) in actions {
        let logical_pool = if matches!(resource, Resource::Object(..)) {
            pools[0]
        } else {
            pools[1]
        };
        let target_epoch = match resource {
            Resource::Block(shard, volume, epoch) => Some(
                super::block::move_planned(
                    &source.expect("validated Block configuration"),
                    &target,
                    shard,
                    volume,
                    epoch,
                    pools,
                    backing,
                )?
                .0,
            ),
            Resource::Files(dataset, publication) => {
                native::move_files_pool_checked(
                    &source.expect("validated NFS configuration"),
                    &target,
                    Some((dataset, publication)),
                    backing,
                )?;
                None
            }
            Resource::Object(socket, change) => {
                apply_s3(&socket, native::ControlRequest::PublishObjectOwner(change))?;
                None
            }
            Resource::NewObject(socket, change) => {
                apply_s3(&socket, native::ControlRequest::EnrollObjectBucket(change))?;
                None
            }
            Resource::NewBlock(shard, volume, epoch, bytes) => {
                super::block::provision_planned(&target, shard, volume, epoch, pools[1], bytes)?;
                Some(epoch.0)
            }
            Resource::NewFiles(dataset) => {
                native::provision_files_pool(&target, dataset, pools[1])?;
                None
            }
        };
        println!(
            "{}",
            serde_json::json!({
                "id": id,
                "destination_pool": native::control::hex(&logical_pool),
                "capacity_pool": native::control::hex(&pools[1]),
                "block_successor_epoch": target_epoch,
            })
        );
    }
    for endpoint in approval.retire_s3_endpoints {
        apply_s3(
            &root.join(endpoint.gateway_socket),
            native::ControlRequest::RetireObjectEndpoint {
                address: endpoint.address,
            },
        )?;
        println!(
            "{}",
            serde_json::json!({"retired_s3_endpoint": endpoint.address})
        );
    }
    Ok(())
}

fn apply_s3(socket: &Path, request: native::ControlRequest) -> Result<()> {
    let reply = native::control(socket, &request)?;
    if !reply.ok {
        return Err(Error::Conflict(reply.error.unwrap_or_default()));
    }
    Ok(())
}
