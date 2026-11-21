use model::Result;

/// Immutable owned result. A native backend retains its reservation through the final clone/slice.
/// Domain-decoded objects and explicit caller copies are separate allocations, not covered by it.
pub type StateValue = bytes::Bytes;

pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STATE_BATCH: usize = 128;
pub const MAX_ATOMIC_STATE_BYTES: usize = 60 * 1024;
pub const MAX_STATE_MUTATIONS: usize = 32;
pub const MAX_STATE_KEY_BYTES: usize = 7936;

#[derive(Debug, Clone, Copy)]
pub enum StateCondition {
    Any,
    Missing,
    Revision(model::ChunkId),
}
#[derive(Debug, Clone)]
pub struct StateMutation {
    pub key: String,
    pub condition: StateCondition,
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct StatePage {
    pub keys: Vec<String>,
    pub next_cursor: Option<String>,
}

pub type RecordLookup<'a> = dyn Fn(&str) -> Result<Option<StateValue>> + 'a;
pub type RecordVisit<'a> = dyn FnMut(&RecordLookup<'_>) -> Result<()> + 'a;

/// Protocol records owned by the same storage authority as user data.
/// A successful save is durable; no filesystem namespace is part of this contract.
pub trait StateStore: Send + Sync {
    /// Native results own their byte reservation until the last backing-buffer owner drops.
    /// Cloning/slicing shares that charge; no Snapshot or I/O permit is retained by the result.
    /// Verified empty results may use a static empty value. Domain decoding and explicit copies
    /// allocate separately; this contract does not account for those objects or promise RSS.
    fn load(&self, key: &str) -> Result<Option<StateValue>>;
    /// Visit bounded inline records in one read view where the backend supports snapshots.
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        visit(&|key| self.load(key))
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()>;
    fn remove(&self, key: &str) -> Result<()>;
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage>;
    /// Atomic small-record CAS batch. Check every condition before changing any key.
    fn apply(&self, changes: &[StateMutation]) -> Result<()>;
}
