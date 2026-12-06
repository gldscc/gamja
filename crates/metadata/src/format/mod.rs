use kv::TableDefinition;
use model::*;
mod decode;
mod key;
mod record;
pub(crate) use decode::*;
pub(crate) use key::*;
pub(crate) use record::*;
pub(crate) const SYSTEM: TableDefinition<&str, u64> = TableDefinition::new("system");
pub(crate) const OP_COUNTERS: TableDefinition<u64, &[u8]> = TableDefinition::new("op_counters");
pub(crate) const OPERATIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("operations");
pub(crate) const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("objects");
pub const SCHEMA_VERSION: u64 = 2;
pub(crate) const RECORD_VERSION: u8 = 2;
pub(crate) const MAX_KEY_BYTES: usize = 4096;
pub(crate) const MAX_RECORD_BYTES: usize =
    2 + 8 + 16 + 8 + 2 + MAX_KEY_BYTES + 8 + 32 + 8 + 4 + MAX_META_BYTES;
