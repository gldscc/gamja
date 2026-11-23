//! Durable, exclusive binding of the common approval journal to a Pool root.
use super::{
    OpenMode, Pool, files_journal,
    format::{FORMAT_KEY, PoolFormat},
};
use crate::{
    approval::Shared,
    block::{self, journal_migration::LegacyIndex},
};
use model::{Error, Result};
use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use volume::{
    Limits, Store,
    device::Group,
    journal::{Record, Shard, approval::Checkpoint},
};

const BINDING: &[u8] = b"\x80pool/shared-approval-instance";
const BLOCK_INTENT: &[u8] = b"\x80pool/shared-block-migration";
const SHARDS: [u16; 2] = [0, 1];
const SIDECAR_SUFFIX: &str = ".store-approval";

#[derive(Clone, Copy)]
struct Binding {
    instance: u128,
    retain_s3: bool,
    retain_files: bool,
}

impl Binding {
    fn encode(self) -> [u8; 17] {
        let mut bytes = [0; 17];
        bytes[..16].copy_from_slice(&self.instance.to_be_bytes());
        bytes[16] = u8::from(self.retain_s3) | (u8::from(self.retain_files) << 1);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; 17] = bytes.try_into().map_err(|_| invalid_binding())?;
        let instance = u128::from_be_bytes(bytes[..16].try_into().unwrap());
        if instance == 0 || bytes[16] > 3 {
            return Err(invalid_binding());
        }
        Ok(Self {
            instance,
            retain_s3: bytes[16] & 1 != 0,
            retain_files: bytes[16] & 2 != 0,
        })
    }
}

struct BlockIntent {
    source: PoolFormat,
    path: PathBuf,
}

impl BlockIntent {
    fn encode(&self) -> Vec<u8> {
        let source = self.source.encoded();
        let mut encoded = Vec::with_capacity(1 + source.len() + self.path.as_os_str().len());
        encoded.push(source.len() as u8);
        encoded.extend_from_slice(source);
        encoded.extend_from_slice(self.path.as_os_str().as_bytes());
        encoded
    }

    fn decode(value: &[u8]) -> Result<Self> {
        let (&len, rest) = value.split_first().ok_or_else(invalid_binding)?;
        let (source, path) = rest
            .split_at_checked(usize::from(len))
            .ok_or_else(invalid_binding)?;
        let source = PoolFormat::read(Some(source))?;
        let path = PathBuf::from(OsStr::from_bytes(path));
        if matches!(
            source,
            PoolFormat::SharedApproval | PoolFormat::MigratingBlockApproval
        ) || !path.is_absolute()
        {
            return Err(invalid_binding());
        }
        Ok(Self { source, path })
    }
}

/// Owns the bound backend and its recovered execution state together.
pub struct SharedPool<D, const SLOTS: usize> {
    pub(crate) pool: Pool,
    pub(crate) shared: Shared<D, SLOTS>,
}

impl<D, const SLOTS: usize> SharedPool<D, SLOTS> {
    pub fn id(&self) -> [u8; 16] {
        self.pool.id()
    }

    pub fn checkpoint(&self, maximum: usize) -> Result<Checkpoint> {
        self.shared.checkpoint(&self.pool, maximum)
    }

    /// Collect a checkpointed Pool. Its approval admission stays closed until reopen.
    pub fn collect(
        &mut self,
        options: crate::gc::Options,
        timeout: std::time::Duration,
    ) -> Result<crate::gc::Stats> {
        crate::gc::collect_shared(&self.pool, &mut self.shared.executor, options, timeout)
    }
}

impl Pool {
    pub(super) fn require_legacy_open(format: PoolFormat) -> Result<()> {
        match format {
            PoolFormat::SharedApproval => Err(Error::Conflict(
                "Pool requires its bound shared approval journal".into(),
            )),
            PoolFormat::MigratingBlockApproval => Err(Error::Conflict(
                "Pool requires completion of its Block journal migration".into(),
            )),
            _ => Ok(()),
        }
    }

    /// Settle segmented S3 and Files approvals before publishing the new lanes.
    /// The Group owner lock excludes another writer for the format change.
    pub fn bind_shared_approval(paths: &[PathBuf], limits: Limits) -> Result<()> {
        Self::bind_shared(paths, limits, None)
    }

    /// Move the configured legacy Block journal before the shared cutover.
    /// A previously fenced attempt resumes using its committed source path.
    pub fn bind_shared_approval_with_block(
        paths: &[PathBuf],
        limits: Limits,
        journal: &Path,
    ) -> Result<()> {
        Self::bind_shared(paths, limits, Some(journal))
    }

    fn bind_shared(paths: &[PathBuf], limits: Limits, block_path: Option<&Path>) -> Result<()> {
        let (store, format) = Self::open_store(Group::open(paths)?, limits)?;
        if format == PoolFormat::SharedApproval {
            // Previous publication may have returned OutcomeUnknown. Reopen
            // the exact pair and fail closed if either member is missing.
            let pool = Self::from_open_store(store)?;
            let binding = pool.shared_binding()?;
            pool.attach_retained_payload(binding)?;
            pool.open_shared_lanes(binding)?;
            return Ok(());
        }
        let pool = Self::from_open_store(store)?;
        pool.bind_offline(format, block_path)
    }

    fn bind_offline(mut self, format: PoolFormat, block_path: Option<&Path>) -> Result<()> {
        let saved = self.store.get(BLOCK_INTENT)?;
        let resume = if format == PoolFormat::MigratingBlockApproval {
            Some(BlockIntent::decode(&saved.ok_or_else(invalid_binding)?)?)
        } else {
            if saved.is_some() {
                return Err(invalid_binding());
            }
            None
        };
        let source = resume.as_ref().map_or(format, |intent| intent.source);
        let redo = [
            Shard::has_binding(&self.store, SHARDS[0])?,
            Shard::has_binding(&self.store, SHARDS[1])?,
        ];
        if self.store.get(BINDING)?.is_some()
            || redo[0] != redo[1]
            || (source.s3_journal().is_none() && redo[0])
            || (source.s3_journal() == Some(false) && !redo[0])
        {
            return Err(Error::Conflict(
                "legacy journal bindings require migration before shared approval".into(),
            ));
        }

        let legacy = if let Some(intent) = resume {
            if let Some(path) = block_path
                && path.canonicalize()? != intent.path
            {
                return Err(Error::Conflict(
                    "Block migration source differs from its binding".into(),
                ));
            }
            Some(LegacyIndex::open(self.store.clone(), &intent.path)?)
        } else if block::has_legacy_journal(&self.store)? {
            let path = block_path.ok_or_else(|| {
                Error::Conflict("existing Block journal requires its configured path".into())
            })?;
            Some(self.start_block_migration(source, path)?)
        } else {
            if block_path.is_some() {
                return Err(Error::InvalidArgument(
                    "Pool has no legacy Block journal to migrate",
                ));
            }
            None
        };

        if let Some(legacy) = &legacy {
            legacy.move_pages(&self.store)?;
        }
        self.restore_legacy_journals(source, true)?;
        if source.s3_journal() == Some(false) {
            let journal = self.journal.get().ok_or_else(invalid_binding)?;
            journal.barrier(|| journal.recycle())?;
        }
        self.reconcile_publication_outbox()?;
        self.bind_settled_to_shared(source, legacy.as_ref())
    }

    fn start_block_migration(&self, source: PoolFormat, path: &Path) -> Result<LegacyIndex> {
        // Validate the destination address space before fencing the old owner.
        self.shared_anchor()?;
        let path = path.canonicalize()?;
        let legacy = LegacyIndex::open(self.store.clone(), &path)?;
        legacy.validate_source(&self.store)?;
        let record = BlockIntent { source, path };
        self.store.transaction(|tx| {
            if PoolFormat::read(tx.get(FORMAT_KEY)?.as_deref())? != source
                || tx.get(BLOCK_INTENT)?.is_some()
            {
                return Err(Error::Conflict("Block migration format changed".into()));
            }
            tx.put(BLOCK_INTENT, &record.encode())?;
            tx.put(FORMAT_KEY, PoolFormat::MigratingBlockApproval.encoded())
        })?;
        Ok(legacy)
    }

    fn bind_settled_to_shared(
        &self,
        format: PoolFormat,
        block: Option<&LegacyIndex>,
    ) -> Result<()> {
        if self.has_pending_files_journal()?
            || self
                .journal
                .get()
                .map_or(Ok(false), |journal| journal.has_pending())?
        {
            return Err(Error::Conflict(
                "legacy approvals must be checkpointed before binding shared approval".into(),
            ));
        }
        let expected = if block.is_some() {
            PoolFormat::MigratingBlockApproval
        } else {
            format
        };
        let anchor = self.shared_anchor()?;
        let replace_redo = format.s3_journal() == Some(false)
            || (format.s3_journal() == Some(true)
                && (Shard::has_binding(&self.store, SHARDS[0])?
                    || Shard::has_binding(&self.store, SHARDS[1])?));
        let bind = |tx: &mut volume::Transaction<'_>, directory: &Path| {
            let instance = instance_id(directory)?;
            if PoolFormat::read(tx.get(FORMAT_KEY)?.as_deref())? != expected
                || tx.get(BINDING)?.is_some()
            {
                return Err(Error::Conflict("shared approval binding changed".into()));
            }
            let binding = Binding {
                instance,
                retain_s3: format.s3_journal() == Some(true),
                retain_files: format.files_bound(),
            };
            if let Some(block) = block {
                block.retire(tx)?;
                tx.delete(BLOCK_INTENT)?;
            }
            tx.put(BINDING, &binding.encode())?;
            tx.put(FORMAT_KEY, PoolFormat::SharedApproval.encoded())
        };
        if replace_redo {
            Shard::replace_empty_redo_pair(
                &anchor,
                self.store.clone(),
                SHARDS,
                unframed_only,
                bind,
            )?;
        } else {
            Shard::create_segmented_pair_with_binding(
                &anchor,
                self.store.clone(),
                SHARDS,
                unframed_only,
                bind,
            )?;
        }
        Ok(())
    }

    /// Open and replay a Pool with its committed shared approval binding.
    pub fn open_shared<D, const SLOTS: usize>(
        paths: &[PathBuf],
        limits: Limits,
    ) -> Result<SharedPool<D, SLOTS>> {
        let (store, format) = Self::open_store(Group::open(paths)?, limits)?;
        if format != PoolFormat::SharedApproval {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        Self::open_bound_shared(store)
    }

    /// Reopen the offline owner named by the durable format, settle pending
    /// approvals, then run logical GC under the same exclusive Group lock.
    pub fn collect_offline(
        paths: &[PathBuf],
        limits: Limits,
        options: crate::gc::Options,
        timeout: std::time::Duration,
    ) -> Result<crate::gc::Stats> {
        crate::gc::validate_options(options)?;
        let (store, format) = Self::open_store(Group::open(paths)?, limits)?;
        if format == PoolFormat::SharedApproval {
            let mut bound = Self::open_bound_shared::<(), 1>(store)?;
            while bound.checkpoint(1)?.count() != 0 {}
            return bound.collect(options, timeout);
        }
        let pool = Self::open_legacy_roles(store, format, OpenMode::LogicalMaintenance)?;
        pool.drain(timeout)?;
        crate::gc::collect(&pool, options)
    }

    fn open_bound_shared<D, const SLOTS: usize>(
        store: std::sync::Arc<Store>,
    ) -> Result<SharedPool<D, SLOTS>> {
        let pool = Self::from_open_store(store)?;
        let binding = pool.shared_binding()?;
        pool.attach_retained_payload(binding)?;
        let shared = Shared::recover(&pool, pool.open_shared_lanes(binding)?)?;
        Ok(SharedPool { pool, shared })
    }

    fn shared_anchor(&self) -> Result<PathBuf> {
        self.control_image_sidecar_path(
            SIDECAR_SUFFIX,
            "shared approval journal requires a regular control image",
        )
    }

    fn shared_binding(&self) -> Result<Binding> {
        let value = self.store.get(BINDING)?.ok_or_else(invalid_binding)?;
        Binding::decode(&value)
    }

    fn attach_retained_payload(&self, binding: Binding) -> Result<()> {
        if binding.retain_s3 {
            crate::objects::journal::Journal::attach_checkpointed_payload(
                &self.saved_journal_path()?,
                &self.store,
            )?;
        }
        if binding.retain_files {
            files_journal::attach_checkpointed_payload(self)?;
        }
        Ok(())
    }

    fn open_shared_lanes(&self, binding: Binding) -> Result<[Shard; 2]> {
        let directory = Shard::instance_directory(&self.shared_anchor()?, binding.instance);
        Ok([
            Shard::open(&directory.join("0"), self.store.clone(), SHARDS[0])?,
            Shard::open(&directory.join("1"), self.store.clone(), SHARDS[1])?,
        ])
    }
}

fn instance_id(directory: &Path) -> Result<u128> {
    directory
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("instance-"))
        .filter(|encoded| encoded.len() == 32)
        .and_then(|encoded| u128::from_str_radix(encoded, 16).ok())
        .filter(|&id| id != 0)
        .ok_or_else(invalid_binding)
}

fn invalid_binding() -> Error {
    Error::Corruption("invalid shared approval instance binding".into())
}

fn unframed_only(
    _: &Record,
    _: &Store,
    _: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<()> {
    Err(Error::Corruption(
        "unexpected framed shared approval record".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use volume::device::{FaultAction, FaultInjection};

    #[test]
    fn binds_after_replaying_mixed_legacy_approvals() -> Result<()> {
        use crate::object_approval as s3;
        use bytes::Bytes;
        use contracts::{
            block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
            routing::{OwnerEpoch, ShardId},
        };
        use filesystem::{
            BLOCK_BYTES,
            model::{Kind, SetAttributes},
        };
        use model::{DatasetId, ObjectCondition};
        use std::time::Duration;
        use volume::journal::approval::Work;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool");
        let paths = [path.clone()];
        let block_path = dir.path().join("legacy-block");
        let limits = Limits::default();
        let dataset = DatasetId(18);
        let bucket = DatasetId(27);
        let mut pool = Pool::create_image(path, 512 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(
                files.root(),
                "file",
                Kind::File,
                &SetAttributes::default(),
                None,
            )
            .map_err(files_journal::file_error)?;
        files
            .write(inode, 0, &[1; BLOCK_BYTES])
            .map_err(files_journal::file_error)?;
        let access = Access {
            shard: ShardId(1),
            volume: VolumeId([4; 16]),
            owner_epoch: OwnerEpoch(2),
            attachment: Attachment {
                generation: 3,
                writer: [6; 16],
            },
        };
        let block = block::NativeBlockShard::new(pool.raw_store(), access.shard)
            .with_sector_journal(&block_path)?;
        block.create_volume(access.volume, access.owner_epoch, SECTOR_BYTES as u64)?;
        block.attach(access.volume, access.owner_epoch, access.attachment)?;
        block.write(access, 0, &[11; SECTOR_BYTES])?;
        drop((block, files, pool));

        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        let replacement = [7; BLOCK_BYTES];
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &replacement)?;
        let (store, format) = Pool::open_store(Group::open(&paths)?, limits.clone())?;
        let mut pool = Pool::from_open_store(store)?;
        pool.restore_legacy_journals(format, false)?;
        let body = [21; BLOCK_BYTES];
        let object = pool.user_objects().put_object_bytes(
            bucket,
            "legacy",
            &body,
            ObjectCondition::Missing,
            &[8],
        )?;
        assert!(pool.has_pending_files_journal()?);
        assert!(
            pool.journal
                .get()
                .expect("legacy S3 publisher")
                .has_pending()?
        );
        let original_id = pool.id();
        let legacy_objects = pool.saved_journal_path()?;
        drop(pool);

        Pool::bind_shared_approval_with_block(&paths, limits.clone(), &block_path)?;
        std::fs::rename(&block_path, dir.path().join("retired-block"))?;
        let bound = Pool::open_shared::<s3::Mutation, 4>(&paths, limits.clone())?;
        let pool = &bound.pool;
        assert_eq!(bound.id(), original_id);
        assert!(!pool.has_object_journal());
        assert!(pool.files_journal.is_none());
        let flags = pool.shared_binding()?;
        assert!(flags.retain_s3 && flags.retain_files);
        assert!(!block::has_legacy_journal(&pool.store)?);
        let owner = block::NativeBlockShard::new(pool.raw_store(), access.shard);
        let mut sector = [0; SECTOR_BYTES];
        bound.shared.block.read(&owner, access, 0, &mut sector)?;
        assert_eq!(sector, [11; SECTOR_BYTES]);
        let mut object_body = Vec::new();
        assert_eq!(
            bound
                .shared
                .objects
                .copy(pool, bucket, "legacy", &mut object_body)?,
            object
        );
        assert_eq!(object_body, body);
        let files = pool.filesystem(dataset, false)?;
        let mut actual = [0; BLOCK_BYTES];
        assert_eq!(
            files
                .read(inode, 0, &mut actual)
                .map_err(files_journal::file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(actual, replacement);
        let request = s3::Request::new(
            pool,
            bucket,
            "legacy".into(),
            ObjectCondition::Version(object.version),
            vec![9],
        )?;
        let executor = &bound.shared.executor;
        let receipt = executor.register(request.footprint())?;
        executor.prepared(
            receipt,
            request.prepare(pool, &Bytes::copy_from_slice(&body))?,
        )?;
        let (processed, result) = executor
            .dispatch(Duration::ZERO, |_, work| {
                let Work::Mutation(mutation, publication) = work else {
                    unreachable!()
                };
                mutation.approve(pool, &bound.shared.objects, publication, || Ok(1))
            })?
            .expect("shared PUT is ready");
        assert_eq!(processed, receipt);
        let updated = result?;
        assert_eq!(updated.generation, object.generation + 1);
        drop((owner, files, bound));

        let bound = Pool::open_shared::<(), 4>(&paths, limits.clone())?;
        object_body.clear();
        assert_eq!(
            bound
                .shared
                .objects
                .copy(&bound.pool, bucket, "legacy", &mut object_body)?,
            updated
        );
        assert_eq!(object_body, body);
        drop(bound);
        let options = crate::gc::Options {
            relocate_below_percent: 0,
            ..Default::default()
        };
        assert!(
            Pool::collect_offline(&paths, limits.clone(), options, Duration::from_secs(2))?
                .retired_operations
                > 0
        );

        let bound = Pool::open_shared::<(), 4>(&paths, limits.clone())?;
        object_body.clear();
        assert_eq!(
            bound
                .shared
                .objects
                .copy(&bound.pool, bucket, "legacy", &mut object_body)?,
            updated
        );
        assert_eq!(object_body, body);
        let files = bound.pool.filesystem(dataset, false)?;
        assert_eq!(
            files
                .read(inode, 0, &mut actual)
                .map_err(files_journal::file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(actual, replacement);
        drop((files, bound));

        std::fs::rename(
            &legacy_objects,
            legacy_objects.with_extension("retained-unavailable"),
        )?;
        assert!(Pool::open_shared::<(), 4>(&paths, limits.clone()).is_err());
        assert!(Pool::bind_shared_approval(&paths, limits).is_err());
        Ok(())
    }

    #[test]
    fn refuses_block_journal_before_opening_new_lanes() -> Result<()> {
        use contracts::routing::ShardId;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool");
        let paths = [path.clone()];
        let pool = Pool::create_image(path, 64 << 20, Limits::default())?;
        let owner = block::NativeBlockShard::new(pool.raw_store(), ShardId(1))
            .with_sector_journal(&dir.path().join("block-legacy"))?;
        let generation = pool.store.generation()?;
        drop((owner, pool));

        assert!(matches!(
            Pool::bind_shared_approval(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        let pool = Pool::open(&paths, Limits::default())?;
        assert_eq!(pool.store.generation()?, generation);
        assert!(block::has_legacy_journal(&pool.store)?);
        assert!(pool.store.get(BINDING)?.is_none());
        assert!(!pool.shared_anchor()?.exists());
        Ok(())
    }

    #[test]
    fn resumes_block_approval_after_fault_in_partial_index_transfer() -> Result<()> {
        use contracts::{
            block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
            routing::{OwnerEpoch, ShardId},
        };
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool");
        let paths = [path.clone()];
        let journal_path = dir.path().join("block-legacy");
        let limits = Limits::default();
        let pool = Pool::create_image(path, 64 << 20, limits.clone())?;
        let id = pool.id();
        let access = Access {
            volume: VolumeId([5; 16]),
            shard: ShardId(2),
            owner_epoch: OwnerEpoch(7),
            attachment: Attachment {
                generation: 9,
                writer: [3; 16],
            },
        };
        let owner = block::NativeBlockShard::new(pool.raw_store(), access.shard)
            .with_sector_journal(&journal_path)?;
        owner.create_volume(access.volume, access.owner_epoch, (4 * SECTOR_BYTES) as u64)?;
        owner.attach(access.volume, access.owner_epoch, access.attachment)?;
        owner.write(access, 0, &[13; 3 * SECTOR_BYTES])?;
        owner.discard(access, SECTOR_BYTES as u64, SECTOR_BYTES)?;
        owner.write(access, 2 * SECTOR_BYTES as u64, &[31; SECTOR_BYTES])?;
        drop((owner, pool));

        let pool = Pool::open(&paths, limits.clone())?;
        let legacy = pool.start_block_migration(PoolFormat::Base, &journal_path)?;
        assert_eq!(legacy.move_first_page(&pool.store)?, 1);
        let mut writer = pool.store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(legacy.move_first_page(&pool.store).is_err());
        drop((legacy, pool));

        assert!(matches!(
            Pool::open(&paths, limits.clone()),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::open_for_inspection(&paths, limits.clone()),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::bind_shared_approval_with_block(&paths, limits.clone(), dir.path()),
            Err(Error::Conflict(_))
        ));
        let (store, format) = Pool::open_store(Group::open(&paths)?, limits.clone())?;
        assert_eq!(format, PoolFormat::MigratingBlockApproval);
        let pool = Pool::from_open_store(store)?;
        let legacy = LegacyIndex::open(pool.store.clone(), &journal_path)?;
        legacy.move_pages(&pool.store)?;
        let mut writer = pool.store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(
            pool.bind_settled_to_shared(PoolFormat::Base, Some(&legacy))
                .is_err()
        );
        drop((legacy, pool));

        // Resume using the path in the committed intent.
        Pool::bind_shared_approval(&paths, limits.clone())?;
        std::fs::rename(&journal_path, dir.path().join("retired"))?;
        let bound = Pool::open_shared::<(), 4>(&paths, limits)?;
        assert_eq!(bound.id(), id);
        assert!(!block::has_legacy_journal(&bound.pool.store)?);
        assert!(bound.pool.store.get(BLOCK_INTENT)?.is_none());
        let owner = block::NativeBlockShard::new(bound.pool.raw_store(), access.shard);
        let mut sectors = [0; 4 * SECTOR_BYTES];
        bound.shared.block.read(&owner, access, 0, &mut sectors)?;
        assert_eq!(sectors[..SECTOR_BYTES], [13; SECTOR_BYTES]);
        assert_eq!(sectors[SECTOR_BYTES..2 * SECTOR_BYTES], [0; SECTOR_BYTES]);
        assert_eq!(
            sectors[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
            [31; SECTOR_BYTES]
        );
        assert_eq!(sectors[3 * SECTOR_BYTES..], [0; SECTOR_BYTES]);
        assert!(matches!(
            bound.shared.block.read(
                &owner,
                Access {
                    attachment: Attachment {
                        generation: 8,
                        writer: [3; 16]
                    },
                    ..access
                },
                0,
                &mut sectors
            ),
            Err(Error::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn reuses_legacy_linear_s3_lanes_after_checkpoint_or_interrupted_upgrade() -> Result<()> {
        use model::{DatasetId, ObjectCondition};

        let limits = Limits::default();
        let bucket = DatasetId(27);
        for upgrade_to_direct in [false, true] {
            let dir = tempfile::tempdir()?;
            let paths = [dir.path().join("pool")];
            let pool = Pool::create_image(&paths[0], 96 << 20, limits.clone())?;
            let source = dir.path().join("linear");
            std::fs::create_dir(&source)?;
            for (lane, shard) in SHARDS.into_iter().enumerate() {
                Shard::create(
                    &source.join(lane.to_string()),
                    pool.store.clone(),
                    shard,
                    64 << 20,
                )?;
            }
            pool.store
                .transaction(|tx| Pool::bind_object_journal(tx, &source, PoolFormat::LegacyS3))?;
            let id = pool.id();
            drop(pool);

            let mut pool = Pool::open(&paths, limits.clone())?;
            let body = [17; 64 * 1024];
            let original = pool.user_objects().put_object_bytes(
                bucket,
                "linear",
                &body,
                ObjectCondition::Missing,
                &[1],
            )?;
            assert!(pool.journal.get().unwrap().has_pending()?);
            let direct = if upgrade_to_direct {
                pool.enable_object_journal()?;
                let object = pool.user_objects().put_object_bytes(
                    bucket,
                    "direct",
                    b"retained direct segment",
                    ObjectCondition::Missing,
                    &[2],
                )?;
                pool.checkpoint()?;
                let mut writer = pool.store.begin_write()?;
                writer.inject_fault(Some(FaultInjection {
                    event: 1,
                    action: FaultAction::FailBefore,
                }))?;
                writer.abort()?;
                assert!(
                    pool.bind_settled_to_shared(PoolFormat::DirectS3, None)
                        .is_err()
                );
                drop(pool);
                pool = Pool::open(&paths, limits.clone())?;
                assert_eq!(pool.user_objects().head_object(bucket, "linear")?, original);
                assert_eq!(pool.user_objects().head_object(bucket, "direct")?, object);
                assert!(pool.store.get(BINDING)?.is_none());
                Some(object)
            } else {
                // An active v2 Pool still owns its uncheckpointed decision.
                assert!(matches!(
                    pool.bind_settled_to_shared(PoolFormat::LegacyS3, None),
                    Err(Error::Conflict(_))
                ));
                None
            };
            drop(pool);

            Pool::bind_shared_approval(&paths, limits.clone())?;
            // The common lanes have new identities. The historical linear files
            // are unnecessary even when the direct sibling still has live data.
            for lane in 0..2 {
                std::fs::rename(
                    source.join(lane.to_string()),
                    source.join(format!("retired-{lane}")),
                )?;
            }
            let bound = Pool::open_shared::<(), 4>(&paths, limits.clone())?;
            assert_eq!(bound.id(), id);
            assert!(!bound.pool.has_object_journal());
            let mut output = Vec::new();
            assert_eq!(
                bound
                    .shared
                    .objects
                    .copy(&bound.pool, bucket, "linear", &mut output)?,
                original
            );
            assert_eq!(output, body);
            if let Some(direct) = direct {
                output.clear();
                assert_eq!(
                    bound
                        .shared
                        .objects
                        .copy(&bound.pool, bucket, "direct", &mut output)?,
                    direct
                );
                assert_eq!(output, b"retained direct segment");
            }
        }
        Ok(())
    }

    #[test]
    fn failed_format_publication_after_legacy_checkpoint_preserves_approved_object() -> Result<()> {
        use model::{DatasetId, ObjectCondition};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool");
        let paths = [path.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(19);
        let mut pool = Pool::create_image(path, 64 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        let object = pool.user_objects().put_object_bytes(
            dataset,
            "durable",
            b"old lane",
            ObjectCondition::Missing,
            &[2],
        )?;
        assert!(pool.journal.get().unwrap().has_pending()?);
        assert!(matches!(
            pool.bind_settled_to_shared(PoolFormat::DirectS3, None),
            Err(Error::Conflict(_))
        ));
        drop(pool);

        let pool = Pool::open(&paths, limits.clone())?;
        assert!(!pool.journal.get().unwrap().has_pending()?);
        let mut writer = pool.store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(
            pool.bind_settled_to_shared(PoolFormat::DirectS3, None)
                .is_err()
        );
        drop(pool);

        let pool = Pool::open(&paths, limits.clone())?;
        assert!(pool.store.get(BINDING)?.is_none());
        assert_eq!(pool.user_objects().head_object(dataset, "durable")?, object);
        drop(pool);

        Pool::bind_shared_approval(&paths, limits.clone())?;
        let bound = Pool::open_shared::<(), 4>(&paths, limits)?;
        let mut body = Vec::new();
        assert_eq!(
            bound
                .shared
                .objects
                .copy(&bound.pool, dataset, "durable", &mut body)?,
            object
        );
        assert_eq!(body, b"old lane");
        Ok(())
    }

    #[test]
    fn interrupted_binding_leaves_base_authoritative_and_retry_ignores_orphans() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let paths = [image.clone()];
        let pool = Pool::create_image(&image, 64 << 20, Limits::default())?;
        let original_id = pool.id();
        let anchor = pool.shared_anchor()?;
        let mut writer = pool.store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(pool.bind_settled_to_shared(PoolFormat::Base, None).is_err());
        drop(pool);

        let orphan = std::fs::read_dir(&anchor)?
            .next()
            .expect("private attempt")?
            .path();
        let pool = Pool::open(&paths, Limits::default())?;
        assert_eq!(pool.id(), original_id);
        assert!(pool.store.get(BINDING)?.is_none());
        for shard in SHARDS {
            assert!(!Shard::has_binding(&pool.store, shard)?);
        }
        drop(pool);

        Pool::bind_shared_approval(&paths, Limits::default())?;
        Pool::bind_shared_approval(&paths, Limits::default())?;
        assert!(matches!(
            Pool::open(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        let destination = dir.path().join("image-only-copy");
        assert!(matches!(
            crate::migration::manifest_image(&paths[0], &destination, Limits::default()),
            Err(Error::InvalidArgument(
                "image-only migration cannot copy a shared approval binding"
            ))
        ));
        assert!(!destination.exists());
        let SharedPool { pool, shared } = Pool::open_shared::<(), 4>(&paths, Limits::default())?;
        assert_eq!(pool.id(), original_id);
        let bound = pool.store.get(BINDING)?.expect("published binding");
        let id = Binding::decode(&bound)?.instance;
        assert_ne!(Shard::instance_directory(&anchor, id), orphan);
        drop((shared, pool));

        let bound_dir = Shard::instance_directory(&anchor, id);
        std::fs::rename(bound_dir.join("1"), bound_dir.join("missing-lane"))?;
        assert!(Pool::open_shared::<(), 4>(&paths, Limits::default()).is_err());
        assert!(Pool::bind_shared_approval(&paths, Limits::default()).is_err());
        assert!(!bound_dir.join("1").exists());
        assert!(orphan.exists());
        assert!(matches!(
            Pool::open_for_inspection(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }
}
