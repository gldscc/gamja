//! Durable, exclusive binding of the common approval journal to a Pool root.
use super::{
    Pool, files_journal,
    format::{FORMAT_KEY, PoolFormat},
};
use crate::{approval::Shared, block};
use model::{Error, Result};
use std::path::{Path, PathBuf};
use volume::{
    Limits, Store,
    device::Group,
    journal::{Record, Shard, approval::Checkpoint},
};

const BINDING: &[u8] = b"\x80pool/shared-approval-instance";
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
}

impl Pool {
    pub(super) fn require_legacy_open(format: PoolFormat) -> Result<()> {
        if format == PoolFormat::SharedApproval {
            return Err(Error::Conflict(
                "Pool requires its bound shared approval journal".into(),
            ));
        }
        Ok(())
    }

    /// Settle segmented S3 and Files approvals before publishing the new lanes.
    /// The Group owner lock excludes another writer for the format change.
    pub fn bind_shared_approval(paths: &[PathBuf], limits: Limits) -> Result<()> {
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
        if format.s3_journal() == Some(false)
            || block::has_legacy_journal(&store)?
            || store.get(BINDING)?.is_some()
            || Shard::has_binding(&store, SHARDS[0])?
            || Shard::has_binding(&store, SHARDS[1])?
        {
            return Err(Error::Conflict(
                "legacy journal bindings require migration before shared approval".into(),
            ));
        }

        let mut pool = Self::from_open_store(store)?;
        pool.restore_legacy_journals(format, true)?;
        pool.reconcile_publication_outbox()?;
        pool.bind_settled_to_shared(format)
    }

    fn bind_settled_to_shared(&self, format: PoolFormat) -> Result<()> {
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
        let anchor = self.shared_anchor()?;
        Shard::create_segmented_pair_with_binding(
            &anchor,
            self.store.clone(),
            SHARDS,
            unframed_only,
            |tx, directory| {
                let instance = instance_id(directory)?;
                if PoolFormat::read(tx.get(FORMAT_KEY)?.as_deref())? != format
                    || tx.get(BINDING)?.is_some()
                {
                    return Err(Error::Conflict("shared approval binding changed".into()));
                }
                let binding = Binding {
                    instance,
                    retain_s3: format.s3_journal() == Some(true),
                    retain_files: format.files_bound(),
                };
                tx.put(BINDING, &binding.encode())?;
                tx.put(FORMAT_KEY, PoolFormat::SharedApproval.encoded())
            },
        )?;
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
    fn binds_after_replaying_legacy_s3_and_files_and_preserves_their_locations() -> Result<()> {
        use crate::object_approval as s3;
        use bytes::Bytes;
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
        let limits = Limits::default();
        let dataset = DatasetId(18);
        let bucket = DatasetId(27);
        let mut pool = Pool::create_image(path, 96 << 20, limits.clone())?;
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
        drop((files, pool));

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

        Pool::bind_shared_approval(&paths, limits.clone())?;
        let bound = Pool::open_shared::<s3::Mutation, 4>(&paths, limits.clone())?;
        let pool = &bound.pool;
        assert_eq!(bound.id(), original_id);
        assert!(!pool.has_object_journal());
        assert!(pool.files_journal.is_none());
        let flags = pool.shared_binding()?;
        assert!(flags.retain_s3 && flags.retain_files);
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
        drop((files, bound));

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
        assert_eq!(bound.checkpoint(1)?.count(), 1);
        drop(bound);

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
            pool.bind_settled_to_shared(PoolFormat::DirectS3),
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
        assert!(pool.bind_settled_to_shared(PoolFormat::DirectS3).is_err());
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
        assert!(pool.bind_settled_to_shared(PoolFormat::Base).is_err());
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
