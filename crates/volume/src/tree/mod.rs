//! Immutable copy-on-write B+Tree with bounded page paths and explicit overflow values.
//! Updates only append pages; callers publish the returned root in their volume transaction.

mod batch;
mod bulk;
pub use bulk::BulkBuilder;
mod estimate;
pub use estimate::BulkEstimate;
pub(crate) mod codec;
mod mutate;
mod node;
mod overflow;
mod path;
mod point;
mod read;

use crate::{Address, Error, Result};
pub use batch::Mutation;
pub use read::Cursor;

pub const MAX_DEPTH: usize = 64;
pub const MAX_KEY_BYTES: usize = 8192;
pub const MAX_VALUE_BYTES: usize = 65536;
pub const MAX_SCAN: usize = 128;
/// Conservative requested-heap work allowance; excludes caller input, returned values, backend buffers,
/// allocator overhead, and a backend-owned cache. It is not a whole-process RSS claim.
pub const WORKING_BYTES: usize = 2 * 1024 * 1024;
/// Point-lookup requested heap scratch, excluding returned values and backend buffers/cache.
pub const POINT_WORKING_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tree {
    root: Option<Address>,
}
impl Tree {
    pub const fn new(root: Option<Address>) -> Self {
        Self { root }
    }
    pub const fn empty() -> Self {
        Self { root: None }
    }
    pub const fn root(&self) -> Option<Address> {
        self.root
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct ScanPage {
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    /// Exclusive cursor for another page in the chosen forward/reverse direction.
    pub next_cursor: Option<Vec<u8>>,
}
fn validate_key(key: &[u8]) -> Result<()> {
    if key.len() > MAX_KEY_BYTES {
        Err(Error::InvalidArgument("tree key exceeds 8192 bytes"))
    } else {
        Ok(())
    }
}
