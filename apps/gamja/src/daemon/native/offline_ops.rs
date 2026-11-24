//! Offline native CLI operations: inspection, placement planning, Files pool moves, and object-owner transfer.

use super::{Settings, catalog, config, console, control, nfs_exports, operation};
use model::{DatasetId, Error, Result};
use std::{collections::BTreeSet, path::Path};

pub fn operation_status(socket: &Path) -> Result<String> {
    serde_json::to_string(&operation::read(socket)?).map_err(|e| Error::Backend(Box::new(e)))
}

pub fn inspect_devices(configuration: &Path) -> Result<String> {
    console::inspect_members(&Settings::check(configuration)?)
}

pub fn plan_placement(inventory: &Path) -> Result<String> {
    placement::plan_json(inventory)
}

pub fn plan_quorum(inventory: &Path) -> Result<String> {
    placement::replication::plan_quorum_json(inventory)
}

pub fn plan_stripe(inventory: &Path) -> Result<String> {
    placement::replication::plan_stripe_json(inventory)
}

pub fn inspect_stripes(configuration: &Path) -> Result<String> {
    let settings = Settings::read(configuration)?;
    let offline = pool::OfflinePool::open(
        &settings.recovered_members()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
    )?;
    let state = pool::replication::ReplState::new(offline.raw_store());
    let meta = state.load_meta()?;
    let mut stripes = Vec::new();
    let mut cursor = None;
    while stripes.len() < 4096 {
        let page = state.list_stripe_manifests(cursor, 256)?;
        if page.is_empty() {
            break;
        }
        cursor = page.last().map(|manifest| manifest.segment);
        stripes.extend(page);
        if stripes.len() % 256 != 0 {
            break;
        }
    }
    let (local_shards, local_shard_bytes) = settings
        .replication
        .as_ref()
        .map(|repl| inspect_shard_directory(&repl.shard_directory))
        .transpose()?
        .unwrap_or((0, 0));
    let summary = serde_json::json!({
        "group": control::hex(&offline.id()),
        "meta": meta,
        "stripe_count": stripes.len(),
        "local_shards": local_shards,
        "local_shard_bytes": local_shard_bytes,
        "stripes": stripes,
    });
    serde_json::to_string_pretty(&summary).map_err(|error| Error::Backend(Box::new(error)))
}

fn inspect_shard_directory(root: &Path) -> Result<(u64, u64)> {
    const SHARD_HEADER_BYTES: u64 = 4096;
    if !root.is_dir() {
        return Ok((0, 0));
    }
    let mut count = 0u64;
    let mut bytes = 0u64;
    for bucket in std::fs::read_dir(root)? {
        let bucket = bucket?;
        if !bucket.file_type()?.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(bucket.path())? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(".shard")
                && !name.starts_with(".tmp-")
            {
                let len = entry.metadata()?.len();
                if len >= SHARD_HEADER_BYTES {
                    count = count.saturating_add(1);
                    bytes = bytes.saturating_add(len - SHARD_HEADER_BYTES);
                }
            }
        }
    }
    Ok((count, bytes))
}

pub fn move_files_pool(current: &Path, candidate: &Path) -> Result<()> {
    move_files_pool_checked(current, candidate, None, None)
}

pub(crate) fn provision_files_pool(
    configuration: &Path,
    dataset: DatasetId,
    expected: [u8; 16],
) -> Result<()> {
    let settings = Settings::read(configuration)?;
    let export = settings.nfs.as_ref().ok_or(Error::InvalidArgument(
        "planned Files owner has no root export",
    ))?;
    if export.dataset != dataset.0 || !export.create {
        return Err(Error::InvalidArgument(
            "planned Files owner requires a new independent COW export",
        ));
    }
    let plan = settings.pool_plan(&settings.limits()?)?;
    let allocation = plan.nfs.ok_or(Error::InvalidArgument(
        "planned Files owner needs an independent Pool",
    ))?;
    let primary = pool::OfflinePool::open(
        &settings.member_devices()?,
        settings.approval_directory.as_deref(),
        plan.files,
    )?;
    let owner = pool::OfflinePool::open(
        allocation.devices,
        allocation.approval_directory,
        allocation.limits,
    )?;
    if owner.id() != expected || primary.id() == owner.id() {
        return Err(Error::Conflict(
            "Files config does not match the planned independent Pool".into(),
        ));
    }
    catalog::Catalog::validate_root_dataset(&primary, dataset)?;
    nfs_exports::placement::bind(&primary, Some(&owner), Some(dataset))?;
    owner.filesystem(dataset, true)?;
    Ok(())
}

pub(crate) fn move_files_pool_checked(
    current: &Path,
    candidate: &Path,
    expected: Option<(DatasetId, placement::PublishedOwner)>,
    backing: Option<[&BTreeSet<String>; 2]>,
) -> Result<()> {
    let current = Settings::read(current)?;
    let candidate = Settings::read(candidate)?;
    let dataset = DatasetId(
        current
            .nfs
            .as_ref()
            .ok_or(Error::InvalidArgument("source has no NFS export"))?
            .dataset,
    );
    if candidate.nfs.as_ref().map(|nfs| nfs.dataset) != Some(dataset.0)
        || current.control_socket != candidate.control_socket
    {
        return Err(Error::InvalidArgument(
            "Files move requires the same cold COW export and control socket",
        ));
    }
    let primary_devices = current.member_devices()?;
    if primary_devices != candidate.member_devices()? {
        return Err(Error::InvalidArgument(
            "Files move requires the same primary Pool",
        ));
    }
    if control::load_handoff(&current.control_socket)?.is_some() {
        return Err(Error::Conflict(
            "complete the pending NFS handoff before a cold move".into(),
        ));
    }
    let old = current.pool_plan(&current.limits()?)?;
    let new = candidate.pool_plan(&candidate.limits()?)?;
    let source = old.nfs.ok_or(Error::InvalidArgument(
        "source has no independent Files Pool",
    ))?;
    let target = new.nfs.ok_or(Error::InvalidArgument(
        "candidate has no independent Files Pool",
    ))?;
    let primary = pool::OfflinePool::open(
        &primary_devices,
        current.approval_directory.as_deref(),
        old.files,
    )?;
    let [source_backing, target_backing] = backing.map_or([None; 2], |devices| devices.map(Some));
    let source = pool::OfflinePool::open_for_store_move(
        source.devices,
        source.approval_directory,
        source.limits,
        source_backing,
    )?;
    let target = pool::OfflinePool::open_for_store_move(
        target.devices,
        target.approval_directory,
        target.limits,
        target_backing,
    )?;
    if expected.is_some_and(|(id, owner)| {
        id != dataset || owner.source != source.id() || owner.destination != target.id()
    }) {
        return Err(Error::Conflict(
            "Files move does not match the planned dataset or Pools".into(),
        ));
    }
    nfs_exports::placement::move_owner(
        &primary,
        &source,
        &target,
        dataset,
        expected.map(|(_, owner)| owner),
    )
}

pub fn freeze_object_owner(configuration: &Path, expected_epoch: u64) -> Result<String> {
    let settings = Settings::read(configuration)?;
    let placement = dedicated_object_owner(&settings, expected_epoch)?;
    let pool = pool::OfflinePool::open(
        &settings.member_devices()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
    )?;
    let receipt = config::object_routing::freeze_source(placement, &pool, expected_epoch)?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn prepare_object_owner_copy(
    configuration: &Path,
    expected_epoch: u64,
    destination: &Path,
) -> Result<String> {
    let settings = Settings::read(configuration)?;
    let placement = dedicated_object_owner(&settings, expected_epoch)?;
    let source = pool::OfflinePool::open_for_object_owner_copy(
        &settings.member_devices()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
    )?;
    let freeze = config::object_routing::source_freeze_receipt(placement, &source, expected_epoch)?;
    let mut prepared = None;
    source.prepare_object_owner_copy(destination, |copy| {
        config::object_routing::verify_owner_copy_payloads(placement, copy)?;
        prepared = Some(config::object_routing::mark_prepared_copy(&freeze, copy)?);
        Ok(())
    })?;
    let prepared =
        prepared.ok_or_else(|| Error::Corruption("owner copy was not verified".into()))?;
    serde_json::to_string(&prepared).map_err(|error| Error::Backend(Box::new(error)))
}

fn dedicated_object_owner(
    settings: &Settings,
    expected_epoch: u64,
) -> Result<&config::object_routing::Settings> {
    let placement = settings
        .object_routing
        .as_ref()
        .ok_or(Error::InvalidArgument(
            "operation requires a configured S3 object owner",
        ))?;
    if settings.s3.is_some()
        || settings.nfs.is_some()
        || settings.block.is_some()
        || settings.registry.is_some()
    {
        return Err(Error::InvalidArgument(
            "operation requires a dedicated S3 object owner",
        ));
    }
    if expected_epoch != placement.epoch {
        return Err(Error::InvalidArgument(
            "expected owner epoch differs from the configuration",
        ));
    }
    Ok(placement)
}

pub fn transfer_object_owner(source: &Path, destination: &Path) -> Result<String> {
    let source = Settings::read(source)?;
    let destination = Settings::read(destination)?;
    let (prior, pool) = open_transfer_owner(&source)?;
    let (next, copy) = open_transfer_owner(&destination)?;
    let receipt = config::object_routing::transfer(prior, &pool, next, &copy)?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn authorize_object_owner_transfer(
    config: &Path,
    prepared: &Path,
    next_epoch: u64,
    signing_key: &Path,
) -> Result<String> {
    let settings = Settings::read(config)?;
    let (routing, pool) = open_transfer_owner(&settings)?;
    let authorization =
        config::object_routing::authorize(routing, &pool, prepared, next_epoch, signing_key)?;
    serde_json::to_string(&authorization).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn activate_object_owner_transfer(config: &Path, authorization: &Path) -> Result<String> {
    let settings = Settings::read(config)?;
    let (routing, pool) = open_transfer_owner(&settings)?;
    let receipt = config::object_routing::activate(routing, &pool, authorization)?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn verify_object_owner_transfer(
    config: &Path,
    dataset: u64,
    shard: u32,
    authorization: &Path,
    public_key: &Path,
) -> Result<String> {
    let settings = Settings::check(config)?;
    let receipt = config::object_routing::verify_remote(
        &settings,
        dataset,
        shard,
        authorization,
        public_key,
    )?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn rebase_object_owner_copy(config: &Path) -> Result<()> {
    let settings = Settings::read(config)?;
    let epoch = settings
        .object_routing
        .as_ref()
        .map_or(0, |routing| routing.epoch);
    let routing = dedicated_object_owner(&settings, epoch)?;
    pool::OfflinePool::rebase_object_owner_copy(
        &settings.member_devices()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
        |copy| config::object_routing::verify_rebased_copy(routing, copy),
    )
}

fn open_transfer_owner(
    settings: &Settings,
) -> Result<(&config::object_routing::Settings, pool::OfflinePool)> {
    let epoch = settings
        .object_routing
        .as_ref()
        .map_or(0, |routing| routing.epoch);
    let routing = dedicated_object_owner(settings, epoch)?;
    let pool = pool::OfflinePool::open_for_object_owner_transfer(
        &settings.member_devices()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
    )?;
    Ok((routing, pool))
}

pub(crate) fn reject_offline_object_mutation(pool: &pool::Pool) -> Result<()> {
    config::object_routing::reject_offline_object_mutation(pool)
}
