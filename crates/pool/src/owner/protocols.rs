//! Protocol and service view constructors over a shared Pool owner.

use crate::blob::NativeBlob;
use metadata::MetadataStore;
use model::{DatasetId, Error, Result};
use std::sync::Arc;

use super::{Files, FilesApprovalFactory, Objects, Pool, dataset_shard, scope_shard};

impl Pool {
    pub fn objects(&self) -> Arc<Objects> {
        Arc::clone(&self.objects)
    }

    /// Open the block view on the same storage engine used by Objects and Files.
    pub fn block_owner(
        &self,
        shard: contracts::routing::ShardId,
    ) -> crate::block::NativeBlockShard {
        crate::block::NativeBlockShard::new(Arc::clone(&self.store), shard)
    }

    /// Ordinary user PUTs up to 1 MiB are eligible for atomic publication by default.
    pub fn user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        Arc::clone(&self.default_user_objects)
    }

    /// Embedded-only threshold: 0 keeps the generic durable streaming path; at most 1 MiB.
    pub fn user_objects_with_threshold(
        &self,
        threshold: usize,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        match threshold {
            0 => Ok(Arc::clone(&self.zero_threshold_user_objects)),
            crate::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES => {
                Ok(Arc::clone(&self.default_user_objects))
            }
            _ if threshold > crate::blob::MAX_SMALL_BYTES => Err(Error::InvalidArgument(
                "small-object threshold exceeds native 1 MiB encoding bound",
            )),
            _ => Ok(Self::build_user_service(
                &self.objects,
                &self.metadata,
                &self.blob,
                threshold,
            )),
        }
    }

    pub(super) fn build_user_service(
        objects: &Arc<Objects>,
        metadata: &Arc<MetadataStore>,
        blob: &Arc<NativeBlob>,
        threshold: usize,
    ) -> Arc<dyn contracts::ObjectService> {
        let service: Arc<dyn contracts::ObjectService> = if threshold == 0 {
            Arc::clone(objects) as Arc<dyn contracts::ObjectService>
        } else {
            Arc::new(crate::objects::SmallObjects::new(
                Arc::clone(objects),
                Arc::clone(metadata),
                Arc::clone(blob),
                threshold,
                true,
            ))
        };
        Arc::new(crate::protocol::UserObjects(service))
    }

    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::new(
            Arc::clone(&self.protocol_service),
            scope,
        )?))
    }

    pub fn tenant_protocol_objects(
        &self,
        scope: &str,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::tenant(
            Arc::clone(&self.protocol_service),
            scope,
        )?))
    }

    pub fn protocol_records(&self, scope: &str) -> Result<Arc<dyn contracts::StateStore>> {
        let shard = scope_shard(scope);
        if let Some(records) = self.records.get_cached(shard, scope) {
            return Ok(records);
        }
        let records = self.records.get_or_insert_with(
            shard,
            scope,
            str::to_owned,
            "protocol scope limit reached",
            || {
                Ok(Arc::new(crate::protocol::Records::new(
                    Arc::clone(&self.store),
                    self.protocol_objects(&format!("records-{scope}"))?,
                    scope,
                )?))
            },
        )?;
        Ok(records)
    }

    pub fn projection_store(&self) -> crate::projection::ProjectionStore {
        crate::projection::ProjectionStore::new(Arc::clone(&self.store), Arc::clone(&self.blob))
    }

    pub fn worm_lock_store(&self) -> crate::backup::WormLockStore {
        crate::backup::WormLockStore::new(Arc::clone(&self.store))
    }

    /// Read the registration without opening or initializing a Files dataset.
    pub fn contains_filesystem(&self, dataset: DatasetId) -> Result<bool> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        let key = crate::filesystem::catalogue_key(dataset);
        crate::filesystem::read_registration(self.store.get(&key)?.as_deref())
    }

    pub fn files_port(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<dyn contracts::files::FilesPort>> {
        Ok(self.filesystem(dataset, create)?)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        self.check_files_move(dataset)?;
        let shard = dataset_shard(dataset);
        if let Some(existing) = self.files.get_cached(shard, &dataset) {
            return Ok(existing);
        }
        let approval_factory = self
            .files_approval
            .lock()
            .map_err(|_| {
                Error::ResourceExhausted("filesystem approval registry is poisoned".into())
            })?
            .as_ref()
            .map(Arc::clone);
        self.files.get_or_insert_with(
            shard,
            &dataset,
            |&id| id,
            "configured filesystem limit reached",
            || {
                let namespace = crate::filesystem::namespace(dataset);
                let key = crate::filesystem::catalogue_key(dataset);
                let exists = self.contains_filesystem(dataset)?;
                if !exists && !create {
                    return Err(Error::NotFound);
                }
                let database = kv::Database::raw(Arc::clone(&self.store), &namespace)?;
                let filesystem = if exists {
                    Files::open_database(
                        database,
                        dataset,
                        Arc::clone(&self.metadata),
                        Arc::clone(&self.blob),
                    )
                } else {
                    Files::initialize_with_commit(
                        database,
                        dataset,
                        Arc::clone(&self.metadata),
                        Arc::clone(&self.blob),
                        |tx| {
                            tx.with_native(|raw| raw.put(&key, crate::filesystem::REGISTRATION))
                                .map_err(filesystem::model::Error::from)
                        },
                    )
                }
                .map_err(|e| Error::Backend(Box::new(e)))?;
                let filesystem = filesystem
                    .with_atomic_writer(Arc::new(crate::filesystem::Blocks(Arc::clone(&self.blob))))
                    .map_err(|e| Error::Backend(Box::new(e)))?
                    .with_native_reads(
                        NativeBlob::read_range_at,
                        |blob, snapshot, receipt| {
                            let head = blob
                                .store()
                                .reserve_memory(size_of::<filesystem::model::Attributes>())?;
                            blob.pinned_body(snapshot, receipt, head, false)
                        },
                        NativeBlob::read_frames_at,
                    );
                let filesystem = if let Some(factory) = approval_factory {
                    filesystem.with_approval(factory(dataset))
                } else {
                    filesystem
                };
                Ok(Arc::new(filesystem))
            },
        )
    }

    /// Install a `Weak<Runtime>`-backed factory so `Pool::filesystem` attaches `FilesApproval`
    /// without forming any `Arc<Runtime>` reference cycle.
    pub(crate) fn set_files_approval_factory(&self, factory: FilesApprovalFactory) -> Result<()> {
        let mut slot = self.files_approval.lock().map_err(|_| {
            Error::ResourceExhausted("filesystem approval registry is poisoned".into())
        })?;
        *slot = Some(factory);
        Ok(())
    }

    /// A live checkpoint checks the move fence inside its admitted writer.
    pub(crate) fn filesystem_for_checkpoint(&self, dataset: DatasetId) -> Result<Arc<Files>> {
        match self.files.get_cached(dataset_shard(dataset), &dataset) {
            Some(files) => Ok(files),
            None => self.filesystem(dataset, false),
        }
    }
}
