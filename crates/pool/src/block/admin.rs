//! CSI provisioning uses the same durable attachment fence as the offline owner.
use super::*;
use contracts::block::BlockAdmin;

impl NativeBlockShard {
    pub fn validate_provisioning(&self) -> Result<()> {
        if self.uses_journal() {
            return Err(Error::InvalidArgument(
                "remote Block provisioning currently requires a COW owner",
            ));
        }
        Ok(())
    }

    fn delete_cow(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.validate_provisioning()?;
        let scope = Scope::new(self.shard, volume)?;
        if self.store.get(scope.key())?.is_none() {
            return Ok(());
        }
        // Retiring a migration donor is not permission to erase its recovery source.
        if self.store.get(&scope.sector(u64::MAX))?.is_some() {
            return Err(Error::Conflict("Block move source must be retained".into()));
        }
        self.retire_volume(volume, epoch)?;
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
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.validate_provisioning()?;
        self.create_volume(volume, epoch, bytes)
    }
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.validate_provisioning()?;
        self.attach(volume, epoch, attachment)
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
            return self.change_state(volume, epoch, |state| {
                if state.status != Status::Detached
                    || state.attachment.generation >= attachment.generation
                {
                    return Err(Error::Conflict(
                        "Block attachment advanced during revoke".into(),
                    ));
                }
                attachment.validate()?;
                state.attachment = attachment;
                Ok(true)
            });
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

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.delete_cow(volume, epoch)
    }
}
