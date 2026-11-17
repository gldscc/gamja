use model::Result;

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

/// Protocol records owned by the same storage authority as user data.
/// A successful save is durable; no filesystem namespace is part of this contract.
pub trait StateStore: Send + Sync {
    fn load(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()>;
    fn remove(&self, key: &str) -> Result<()>;
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage>;
    /// Atomic small-record CAS batch. Check every condition before changing any key.
    fn apply(&self, changes: &[StateMutation]) -> Result<()>;
}
