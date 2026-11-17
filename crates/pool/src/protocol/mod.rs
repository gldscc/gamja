mod objects;
mod state;
pub use objects::{ScopedObjects, UserObjects};
pub use state::Records;

pub const SYSTEM_DATASET: model::DatasetId = model::DatasetId(u64::MAX);
