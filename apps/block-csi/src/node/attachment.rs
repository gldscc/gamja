//! Local stage and bind-mount operations with their durable record updates.
use super::{
    Device, MAX_TARGETS, MAX_VOLUMES, Record, State, device, kernel,
    target::{self, Target},
};
use crate::{config, credentials::OwnerTls, protocol::PublishGrant};
use contracts::{
    block::{Attachment, VolumeId},
    routing::{OwnerEpoch, OwnerMap, ShardId},
};
use node::{BlockFrontend, BlockRoute};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tonic::Status;
use transport::BlockClient;

impl State {
    pub(super) fn record(&self, id: &str) -> Result<PathBuf, Status> {
        config::identity(id).map_err(|_| Status::invalid_argument("invalid Block volume ID"))?;
        Ok(self.directory.join(format!("{id}.json")))
    }

    pub(super) fn stage(
        &mut self,
        id: String,
        path: &str,
        grant: PublishGrant,
    ) -> Result<(), Status> {
        if self.stalled_start {
            return Err(Status::failed_precondition(
                "an ublk startup timed out; restart the node plugin before staging another volume",
            ));
        }
        let stage = target::resolve(&self.kubelet, path)?;
        let path = self.record(&id)?;
        let volume = VolumeId(config::identity(&id).map_err(unavailable)?);
        let existing = Record::load(&path).map_err(status)?;
        if let Some(record) = &existing {
            ensure_not_relocating(record)?;
            if record.grant != grant
                || record.stage != stage
                || record
                    .kernel_writer
                    .is_some_and(|writer| writer != self.writer)
            {
                return Err(Status::failed_precondition(
                    "a different generation is still staged",
                ));
            }
            if let Some(writer) = record.kernel_writer {
                if let Some(device) = kernel::Device::adopt(
                    &self.directory,
                    volume,
                    &grant,
                    writer,
                    record.device,
                    Some(&self.credentials),
                )
                .map_err(status)?
                {
                    self.devices.insert(id, Device::Kernel(device));
                    return Ok(());
                }
            } else if matches!(self.devices.get(&id), Some(Device::Ublk(device)) if device.running())
            {
                return Ok(());
            }
            if !record.targets.is_empty() {
                return Err(Status::failed_precondition(
                    "unpublish the prior device before restaging it",
                ));
            }
        }
        if self.devices.len() >= MAX_VOLUMES && !self.devices.contains_key(&id) {
            return Err(Status::resource_exhausted(
                "worker Block device budget reached",
            ));
        }
        self.devices.remove(&id);
        let use_kernel = existing
            .as_ref()
            .map_or(self.kernel_backend, |record| record.kernel_writer.is_some());
        let kernel_device = if use_kernel {
            kernel::Device::open(
                &self.directory,
                volume,
                &grant,
                self.writer,
                &self.credentials,
            )
            .map_err(status)?
        } else {
            None
        };
        let (device, kernel_writer) = if let Some(device) = kernel_device {
            (Device::Kernel(device), Some(self.writer))
        } else {
            if existing
                .as_ref()
                .is_some_and(|record| record.kernel_writer.is_some())
            {
                return Err(Status::failed_precondition(
                    "an existing kernel attachment cannot fall back to ublk",
                ));
            }
            fs::metadata("/dev/ublk-control").map_err(status)?;
            let device = device::Device::start(self.frontend(&id, &grant)?).map_err(|error| {
                self.stalled_start = error.kind() == io::ErrorKind::TimedOut;
                status(error)
            })?;
            (Device::Ublk(device), None)
        };
        let identity = fs::metadata(device.path()).map_err(status)?;
        if !identity.file_type().is_block_device() {
            return Err(Status::failed_precondition(
                "Block path is not a block device",
            ));
        }
        Record {
            grant,
            stage,
            device: identity.rdev(),
            kernel_writer,
            relocation: None,
            targets: Vec::new(),
        }
        .save(&path)
        .map_err(status)?;
        self.devices.insert(id, device);
        Ok(())
    }

    fn frontend(&self, id: &str, grant: &PublishGrant) -> Result<Arc<BlockFrontend>, Status> {
        let tls = OwnerTls::read(&self.credentials).map_err(unavailable)?;
        if transport::peer_writer_identity(&tls.certificate).map_err(unavailable)? != self.writer {
            return Err(Status::failed_precondition(
                "CSI node certificate changed; restart the node plugin",
            ));
        }
        let volume = VolumeId(config::identity(id).map_err(unavailable)?);
        let (layout, map_epoch) = grant.placement(volume).map_err(unavailable)?;
        let mut routes = Vec::with_capacity(grant.routes.len());
        for route in &grant.routes {
            let peer = BlockClient::with_tls(
                tls.client(route.address),
                &tls.ca,
                &tls.certificate,
                &tls.key,
            )
            .map_err(unavailable)?;
            routes.push((
                ShardId(route.shard),
                BlockRoute {
                    owner_epoch: OwnerEpoch(route.epoch),
                    owner: Arc::new(peer),
                },
            ));
        }
        let map = OwnerMap::new(map_epoch, routes).map_err(unavailable)?;
        BlockFrontend::new(
            layout,
            Arc::new(map),
            Attachment {
                generation: grant.generation,
                writer: self.writer,
            },
        )
        .map(Arc::new)
        .map_err(unavailable)
    }

    pub(super) fn publish(
        &mut self,
        id: &str,
        target_path: &str,
        stage_path: &str,
        grant: PublishGrant,
    ) -> Result<(), Status> {
        let path = self.record(id)?;
        let target = target::resolve(&self.kubelet, target_path)?;
        let stage = target::resolve(&self.kubelet, stage_path)?;
        let mut record = Record::load(&path)
            .map_err(status)?
            .ok_or_else(|| Status::failed_precondition("stage the Block volume first"))?;
        ensure_not_relocating(&record)?;
        if stage != record.stage
            || grant != record.grant
            || record
                .kernel_writer
                .is_some_and(|writer| writer != self.writer)
        {
            return Err(Status::failed_precondition(
                "publish context differs from the staged attachment",
            ));
        }
        if let Some(writer) = record.kernel_writer {
            let volume = VolumeId(config::identity(id).map_err(unavailable)?);
            let device = kernel::Device::adopt(
                &self.directory,
                volume,
                &grant,
                writer,
                record.device,
                Some(&self.credentials),
            )
            .map_err(status)?
            .ok_or_else(|| Status::failed_precondition("staged kernel Block device is missing"))?;
            self.devices.insert(id.to_owned(), Device::Kernel(device));
        }
        let device = self
            .devices
            .get(id)
            .filter(|device| !matches!(device, Device::Ublk(device) if !device.running()))
            .ok_or_else(|| Status::failed_precondition("local Block device is unavailable"))?;
        let owned = record.targets.contains(&target);
        match Target::inspect(&target).map_err(status)? {
            Target::Block(number) => {
                return if owned && number == record.device {
                    Ok(())
                } else {
                    Err(Status::failed_precondition(
                        "target already exposes a different block device",
                    ))
                };
            }
            Target::Placeholder => {}
            Target::Missing => {
                File::create_new(&target).map_err(status)?;
            }
            Target::Occupied => {
                return Err(Status::failed_precondition(
                    "Block target is not an empty file",
                ));
            }
        }
        if !owned {
            if record.targets.len() >= MAX_TARGETS {
                return Err(Status::resource_exhausted(
                    "volume publication target limit reached",
                ));
            }
            record.targets.push(target.clone());
            record.save(&path).map_err(status)?;
        }
        rustix::mount::mount_bind(device.path(), &target).map_err(|error| status(error.into()))
    }

    pub(super) fn unpublish(&mut self, id: &str, target: &str) -> Result<(), Status> {
        let path = self.record(id)?;
        let mut record = Record::load(&path).map_err(status)?;
        if let Some(record) = &record {
            ensure_not_relocating(record)?;
        }
        let target = match target::resolve(&self.kubelet, target) {
            Ok(target) => target,
            Err(_)
                if Path::new(target).is_absolute()
                    && Path::new(target).starts_with(&self.kubelet)
                    && Path::new(target)
                        .parent()
                        .is_some_and(|parent| !parent.exists()) =>
            {
                if let Some(record) = record.as_mut() {
                    record.targets.retain(|stored| stored != Path::new(target));
                    record.save(&path).map_err(status)?;
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let owned = record
            .as_ref()
            .is_some_and(|record| record.targets.contains(&target));
        match Target::inspect(&target).map_err(status)? {
            Target::Block(number) => {
                if !record
                    .as_ref()
                    .is_some_and(|record| owned && number == record.device)
                {
                    return Err(Status::failed_precondition(
                        "refusing to unmount an unknown block device",
                    ));
                }
                rustix::mount::unmount(&target, rustix::mount::UnmountFlags::empty())
                    .map_err(|error| status(error.into()))?;
            }
            Target::Placeholder | Target::Missing => {}
            Target::Occupied => {
                return Err(Status::failed_precondition(
                    "refusing to remove a nonempty Block target",
                ));
            }
        }
        if let Some(mut record) = record
            && owned
        {
            match fs::remove_file(&target) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(status(error)),
            }
            record.targets.retain(|stored| stored != &target);
            record.save(&path).map_err(status)?;
        }
        Ok(())
    }

    pub(super) fn unstage(&mut self, id: &str, stage: &str) -> Result<(), Status> {
        let path = self.record(id)?;
        let Some(record) = Record::load(&path).map_err(status)? else {
            return Ok(());
        };
        ensure_not_relocating(&record)?;
        if record.stage != Path::new(stage) || !record.targets.is_empty() {
            return Err(Status::failed_precondition(
                "unpublish all Block targets before unstaging",
            ));
        }
        if let Some(writer) = record.kernel_writer {
            let volume = VolumeId(config::identity(id).map_err(unavailable)?);
            kernel::detach(&self.directory, volume, &record.grant, writer).map_err(status)?;
        } else if let Some(Device::Ublk(device)) = self.devices.get_mut(id) {
            device.stop().map_err(status)?;
        }
        self.devices.remove(id);
        Record::remove(&path).map_err(status)
    }
}

fn ensure_not_relocating(record: &Record) -> Result<(), Status> {
    if record.relocation.is_some() {
        return Err(Status::failed_precondition(
            "finish the kernel Block relocation first",
        ));
    }
    Ok(())
}

fn unavailable(_: impl std::fmt::Display) -> Status {
    Status::unavailable("unable to establish the authenticated Block frontend")
}

pub(super) fn status(error: io::Error) -> Status {
    match error.kind() {
        io::ErrorKind::PermissionDenied => {
            Status::permission_denied("worker device or mount permission denied")
        }
        io::ErrorKind::NotFound => Status::unavailable("worker device or state does not exist"),
        _ => Status::failed_precondition(format!("worker Block operation failed: {error}")),
    }
}
