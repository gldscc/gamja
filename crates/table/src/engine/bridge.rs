use contracts::table::TableId;
use model::Result;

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

/// Borrowed key/value mutation staged in a `volume::Transaction`.
#[derive(Clone, Debug)]
pub struct StagedMutation<'a> {
    pub key: &'a [u8],
    pub value: Option<&'a [u8]>,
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

    /// Observes/replicates staged mutations before transaction commit.
    fn on_tx_staged(&self, ctx: &WriteContext, mutations: &[StagedMutation<'_>]) -> Result<()> {
        let _ = (ctx, mutations);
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

/// Default local-only [`DurabilityBridge`] used when running `TableEngine` standalone.
#[derive(Debug, Default)]
pub struct NoopDurabilityBridge;

impl DurabilityBridge for NoopDurabilityBridge {}
