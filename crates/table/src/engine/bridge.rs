use contracts::table::TableId;
use model::Result;
use std::sync::Arc;

/// Classification of write operations passed to [`DurabilityBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOpKind {
    CreateTable,
    DeleteTable,
    PutItem,
    UpdateItem,
    DeleteItem,
    BatchWrite,
    TransactWrite,
    PrepareTransact,
    CommitTransact,
    AbortTransact,
    TtlReap,
    VectorCompact,
    CdcAck,
    GsiApply,
    SplitImport,
    SplitSeal,
    BranchTimestamp,
    AutoRagMeta,
}

/// Contextual metadata for a durable table mutation.
#[derive(Clone, Debug)]
pub struct WriteContext {
    pub table_id: TableId,
    pub kind: WriteOpKind,
}

/// Extension hook allowing `gamja-agent` (Slice 9C) to wire quorum `ReadFence` and
/// Tier 1 `ApprovalJournal` replication without introducing a `pool` dependency here.
pub trait DurabilityBridge: Send + Sync {
    /// Enforces linearizability (e.g., quorum `ReadFence`) before serving `ConsistentRead: true`.
    fn read_fence(&self, table_id: TableId, pk_bytes: Option<&[u8]>) -> Result<()> {
        let _ = (table_id, pk_bytes);
        Ok(())
    }

    /// Gates a mutation before acquiring a local `volume::Store` write transaction.
    fn before_write(&self, ctx: &WriteContext) -> Result<()> {
        let _ = ctx;
        Ok(())
    }

    /// Commits a `TKV1` raw-KV batch through Tier 1 quorum replication.
    ///
    /// Returns `Ok(true)` when the bridge replicated and projected the batch onto `store`,
    /// or `Ok(false)` to fall back to local `store.transaction_wait`.
    fn commit_kv_ops(&self, _table_id: TableId, _encoded_ops: &[u8]) -> Result<bool> {
        Ok(false)
    }

    /// Invoked after a `volume::Store` transaction commits at `generation`.
    fn after_commit(&self, ctx: &WriteContext, generation: u64) -> Result<()> {
        let _ = (ctx, generation);
        Ok(())
    }
}

/// Optional [`DurabilityBridge`] wrapper defaulting to standalone local execution (`None`).
#[derive(Clone)]
pub(crate) struct BridgeSlot(Option<Arc<dyn DurabilityBridge>>);

impl BridgeSlot {
    pub(crate) const fn none() -> Self {
        Self(None)
    }

    pub(crate) fn some(bridge: Arc<dyn DurabilityBridge>) -> Self {
        Self(Some(bridge))
    }

    #[inline]
    pub(crate) fn read_fence(&self, table_id: TableId, pk_bytes: Option<&[u8]>) -> Result<()> {
        match &self.0 {
            Some(bridge) => bridge.read_fence(table_id, pk_bytes),
            None => Ok(()),
        }
    }

    #[inline]
    pub(crate) fn before_write(&self, ctx: &WriteContext) -> Result<()> {
        match &self.0 {
            Some(bridge) => bridge.before_write(ctx),
            None => Ok(()),
        }
    }

    #[inline]
    pub(crate) fn commit_kv_ops(&self, table_id: TableId, encoded_ops: &[u8]) -> Result<bool> {
        match &self.0 {
            Some(bridge) => bridge.commit_kv_ops(table_id, encoded_ops),
            None => Ok(false),
        }
    }

    #[inline]
    pub(crate) fn after_commit(&self, ctx: &WriteContext, generation: u64) -> Result<()> {
        match &self.0 {
            Some(bridge) => bridge.after_commit(ctx, generation),
            None => Ok(()),
        }
    }
}
