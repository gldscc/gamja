//! CSI provisioning uses the same durable attachment fence as the offline owner.
use super::*;
use contracts::block::BlockAdmin;

impl NativeBlockShard {
    pub fn validate_provisioning(&self) -> Result<()> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if self.pipeline.is_some() {
            return Err(Error::InvalidArgument(
                "remote Block provisioning requires a COW or sector journal owner",
            ));
        }
        Ok(())
    }

    pub fn validate_relocation_source(&self) -> Result<()> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if self.pipeline.is_some() {
            return Err(Error::InvalidArgument(
                "online Block relocation requires a COW or sector journal source",
            ));
        }
        Ok(())
    }

    pub fn validate_cow_relocation(&self) -> Result<()> {
        if self.uses_journal() {
            return Err(Error::InvalidArgument(
                "online Block relocation requires a COW destination",
            ));
        }
        Ok(())
    }

    fn delete_volume(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.validate_provisioning()?;
        let scope = Scope::new(self.shard, volume)?;
        if self.store.get(scope.key())?.is_none() {
            return Ok(());
        }
        self.retire(&scope, epoch, true)?;
        if let Some(journal) = &self.journal {
            return journal.delete_retired(&self.store, &scope);
        }
        let batch = self.store.limits().max_write_operations.min(32);
        let mut cursor = scope.key().to_vec();
        loop {
            let scan = self.store.scan(Some(&cursor), batch)?;
            let mut keys = scan
                .entries
                .iter()
                .take_while(|(key, _)| {
                    key.starts_with(scope.key())
                        && key.as_slice() < scope.sector(u64::MAX - 1).as_slice()
                })
                .peekable();
            if keys.peek().is_none() {
                return Ok(());
            }
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                for (key, _) in keys {
                    tx.delete(key)?;
                    cursor.clone_from(key);
                }
                Ok(())
            })?;
        }
    }
}

impl BlockAdmin for NativeBlockShard {
    fn shard(&self) -> ShardId {
        self.shard
    }
    fn pool_id(&self) -> [u8; 16] {
        self.store.id()
    }
    fn import(&self) -> Option<&dyn contracts::block::BlockImport> {
        (!self.uses_journal()).then_some(self)
    }
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.validate_provisioning()?;
        self.create_volume(volume, epoch, bytes)
    }
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.validate_provisioning()?;
        self.attach(volume, epoch, attachment)
    }
    fn supports_attachment_capacity_recovery(&self) -> bool {
        self.standalone_attachment_recovery
    }
    fn recover_attachment_capacity(&self) -> Result<()> {
        if self.standalone_attachment_recovery {
            let started = std::time::Instant::now();
            if let Some(stats) = crate::gc::try_sweep_indexed(&self.store, WRITE_WAIT)? {
                eprintln!(
                    "block_attachment_capacity_sweep shard={} generation={} reusable_segments={} elapsed_us={}",
                    self.shard.0,
                    stats.generation,
                    stats.free_segments,
                    started.elapsed().as_micros()
                );
            }
        }
        Ok(())
    }
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.validate_provisioning()?;
        // An attach may have stopped before recording a grant on this shard.
        let scope = Scope::new(self.shard, volume)?;
        let state = self.load_state(self.store.get(scope.key())?)?;
        state.check_owner(epoch)?;
        if state.status == Status::Detached && state.attachment.generation < attachment.generation {
            // Persist the fence even if the grant was never observed. A delayed grant
            // arriving after this revoke must not make the generation usable.
            return self.change_state(
                volume,
                epoch,
                WriterTransition::Revoke,
                |state, scope, tx| {
                    if state.status != Status::Detached
                        || state.attachment.generation >= attachment.generation
                    {
                        return Err(Error::Conflict(
                            "Block attachment advanced during revoke".into(),
                        ));
                    }
                    attachment.validate()?;
                    state.attachment = attachment;
                    super::migration::revoke_live_activation(tx, scope)?;
                    Ok(true)
                },
            );
        }
        self.detach(volume, epoch, attachment)
    }
    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: contracts::block::Relocation,
    ) -> Result<()> {
        self.validate_provisioning()?;
        self.check_relocation(volume, epoch, proof)
    }

    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: contracts::block::Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.activate_moved_writer(volume, epoch, proof, attachment)
    }

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.delete_volume(volume, epoch)
    }
}
