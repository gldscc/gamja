mod objects;
#[cfg(test)]
mod tests;
pub use objects::{ScopedObjects, UserObjects};

pub const SYSTEM_DATASET: model::DatasetId = model::DatasetId::SYSTEM;
