use super::{
    ControllerStore,
    commands::{StoredExternalAuthConfig, StoredHookConfig},
};
use contracts::{
    events::{HookConfig, HookDlqEntry, OutboxEventRecord},
    ops::{ClusterFeatureGate, ExternalAuthConfig, IlmPolicy, SnapshotSchedule, TenantQuota},
};
use model::Result;

impl ControllerStore {
    pub fn subscribe_outbox(&self) -> tokio::sync::broadcast::Receiver<OutboxEventRecord> {
        self.outbox_tx.subscribe()
    }

    pub fn list_outbox_events(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<OutboxEventRecord>> {
        let snap = self.snapshot.load();
        Ok(snap
            .outbox
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .take(limit)
            .map(|rec| (**rec).clone())
            .collect())
    }

    pub fn replay_outbox_events(
        &self,
        from_seq: u64,
        to_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<OutboxEventRecord>> {
        let snap = self.snapshot.load();
        Ok(snap
            .outbox
            .iter()
            .filter(|rec| rec.seq >= from_seq && to_seq.is_none_or(|max_seq| rec.seq <= max_seq))
            .take(limit)
            .map(|rec| (**rec).clone())
            .collect())
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Ok(self
            .snapshot
            .load()
            .hooks
            .values()
            .map(|h| h.to_masked_config())
            .collect())
    }

    pub fn list_hooks_internal(&self) -> Result<Vec<StoredHookConfig>> {
        Ok(self
            .snapshot
            .load()
            .hooks
            .values()
            .map(|h| (**h).clone())
            .collect())
    }

    pub fn get_hook_internal(&self, hook_id: &str) -> Result<Option<StoredHookConfig>> {
        Ok(self
            .snapshot
            .load()
            .hooks
            .get(hook_id)
            .map(|h| (**h).clone()))
    }

    pub fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        Ok(self
            .snapshot
            .load()
            .hook_dlq
            .values()
            .map(|e| (**e).clone())
            .collect())
    }

    pub fn get_hook_dlq(&self, entry_id: &str) -> Result<Option<HookDlqEntry>> {
        Ok(self
            .snapshot
            .load()
            .hook_dlq
            .get(entry_id)
            .map(|e| (**e).clone()))
    }

    pub fn list_tenant_quotas(&self) -> Result<Vec<TenantQuota>> {
        Ok(self
            .snapshot
            .load()
            .quotas
            .values()
            .map(|q| (**q).clone())
            .collect())
    }

    pub fn list_ilm_policies(&self) -> Result<Vec<IlmPolicy>> {
        Ok(self
            .snapshot
            .load()
            .ilm_policies
            .values()
            .map(|p| (**p).clone())
            .collect())
    }

    pub fn list_snapshot_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Ok(self
            .snapshot
            .load()
            .snapshot_schedules
            .values()
            .map(|s| (**s).clone())
            .collect())
    }

    pub fn feature_gate(&self) -> ClusterFeatureGate {
        (*self.snapshot.load().feature_gate).clone()
    }

    pub fn external_auth_internal(&self) -> StoredExternalAuthConfig {
        (*self.snapshot.load().external_auth).clone()
    }

    pub fn external_auth_config(&self) -> ExternalAuthConfig {
        self.snapshot.load().external_auth.to_masked_config()
    }
}
