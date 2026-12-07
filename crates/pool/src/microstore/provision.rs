//! Disk provisioning and physical target resolution for [`super::MicroStoreRouter`].

use super::{DiskSpec, MicroStoreConfig, MicroStoreShard, health};
use crate::{Pool, approval::Owner};
use contracts::replication::ReplicaId;
use model::{Error, Result};
use replication::slab::SlabFabric;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::{Limits, StoreRuntimeProfile, device::Group};

pub(super) fn open_disk_shards(
    config: &MicroStoreConfig,
    disk: DiskSpec,
    image_capacity: u64,
    fabric: Option<&Arc<SlabFabric>>,
    next_shard_id: &mut u32,
) -> Result<Vec<Arc<MicroStoreShard>>> {
    let count = config.shard_count_for(&disk)?;
    let mut created = Vec::with_capacity(count);
    let mut id_cursor = *next_shard_id;
    let media_class = disk.media_class;
    let mut disk_id = disk.disk_id;

    let disk_approval_root = config
        .approval_root
        .as_ref()
        .map(|root| -> Result<PathBuf> {
            fs::create_dir_all(root)?;
            let disk_dir = root.join(&disk_id);
            fs::create_dir_all(&disk_dir)?;
            Ok(disk_dir)
        })
        .transpose()?;

    let targets = resolve_shard_targets(disk.control_path, disk.devices, count)?;
    for (local_idx, paths) in targets.into_iter().enumerate() {
        let shard_id = id_cursor;
        id_cursor = id_cursor.checked_add(1).ok_or(Error::ResourceExhausted(
            "micro-store shard_id overflow".into(),
        ))?;
        let approval_dir = disk_approval_root
            .as_ref()
            .map(|dir| dir.join(format!("shard-{local_idx:03}")));
        if let Some(dir) = &approval_dir {
            fs::create_dir_all(dir)?;
        }
        let owner = Arc::new(open_or_create_owner(
            &paths,
            approval_dir.as_deref(),
            image_capacity,
            config.limits.clone(),
            fabric.cloned(),
            &config.runtime_profile,
        )?);
        owner.runtime().set_shard_id(shard_id);
        let store = owner.raw_store();
        let container = store.block_container();
        let replica_id = ReplicaId(container.replica_id());
        let slab_region = Arc::clone(container.slab_region());
        let shard_disk_id = if local_idx + 1 == count {
            std::mem::take(&mut disk_id)
        } else {
            disk_id.clone()
        };
        created.push(Arc::new(MicroStoreShard {
            shard_id,
            disk_id: shard_disk_id,
            media_class,
            replica_id,
            slab_region,
            store,
            owner,
            health: health::ShardHealthState::new(),
        }));
    }

    *next_shard_id = id_cursor;
    Ok(created)
}

fn resolve_shard_targets(
    control_path: PathBuf,
    devices: Vec<PathBuf>,
    count: usize,
) -> Result<Vec<Vec<PathBuf>>> {
    if count == 1 {
        return match fs::symlink_metadata(&control_path) {
            Ok(m) if m.is_dir() => {
                let shard_dir = control_path.join("shard-000");
                fs::create_dir_all(&shard_dir)?;
                Ok(vec![vec![shard_dir.join("pool.img")]])
            }
            _ if devices.is_empty() => Ok(vec![vec![control_path]]),
            _ => Ok(vec![devices]),
        };
    }

    if devices.len() == count {
        let unique: BTreeSet<&PathBuf> = devices.iter().collect();
        if unique.len() == count {
            return Ok(devices.into_iter().map(|p| vec![p]).collect());
        }
    }

    let base_dir = match fs::symlink_metadata(&control_path) {
        Ok(m) if m.is_dir() => control_path,
        Ok(m) if m.is_file() => {
            let mut os = control_path.into_os_string();
            os.push(".shards");
            PathBuf::from(os)
        }
        Ok(_) => {
            return Err(Error::InvalidArgument(
                "multi-shard raw block disk requires K distinct device paths or a mounted directory".into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => control_path,
        Err(err) => return Err(err.into()),
    };

    fs::create_dir_all(&base_dir)?;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let shard_dir = base_dir.join(format!("shard-{idx:03}"));
        fs::create_dir_all(&shard_dir)?;
        out.push(vec![shard_dir.join("pool.img")]);
    }
    Ok(out)
}

fn open_or_create_owner(
    paths: &[PathBuf],
    approval_dir: Option<&Path>,
    image_capacity: u64,
    limits: Limits,
    fabric: Option<Arc<SlabFabric>>,
    profile: &StoreRuntimeProfile,
) -> Result<Owner> {
    let Some(primary) = paths.first() else {
        return Err(Error::InvalidArgument(
            "micro-store shard requires at least one device path".into(),
        ));
    };
    match fs::metadata(primary) {
        Ok(meta) if meta.is_file() => {
            Owner::open_for_serving_with_profile(paths, approval_dir, limits, fabric, profile)
        }
        Ok(_) => match Owner::open_for_serving_with_profile(
            paths,
            approval_dir,
            limits.clone(),
            fabric.clone(),
            profile,
        ) {
            Ok(owner) => Ok(owner),
            Err(_) if paths.len() == 1 => {
                let group = Group::format_self_contained_raw_if_blank(primary)?;
                let pool = Pool::initialize_with_fabric(
                    group,
                    approval_dir.map(Path::to_path_buf),
                    limits.clone(),
                    fabric.clone(),
                )?;
                drop(pool);
                Owner::open_for_serving_with_profile(paths, approval_dir, limits, fabric, profile)
            }
            Err(err) => Err(err),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if paths.len() != 1 {
                return Err(Error::InvalidArgument(
                    "multi-device micro-store shard paths must already exist".into(),
                ));
            }
            if let Some(parent) = primary.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let group = Group::create_self_contained_image(primary, image_capacity)?;
            let pool = Pool::initialize_with_fabric(
                group,
                approval_dir.map(Path::to_path_buf),
                limits.clone(),
                fabric.clone(),
            )?;
            drop(pool);
            Owner::open_for_serving_with_profile(paths, approval_dir, limits, fabric, profile)
        }
        Err(err) => Err(err.into()),
    }
}
