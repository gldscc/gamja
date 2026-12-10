#![forbid(unsafe_code)]
//! Storage coordination through service ports, without direct DB or filesystem access.
//!
//! Calls are synchronous and blocking. Async adapters must execute them on bounded workers.

mod decision;
mod object;
pub use object::ObjectCommitParams;
mod read;
mod recovery;
mod upload;
mod validation;

use contracts::{BlobPort, MetadataPort};
use model::{
    CommittedObject, Error, ObjectInfo, ObjectMutation, OperationCursor, OperationDecision,
};

/// Metadata already contains the durable decision even when its notification is deferred.
#[derive(Debug)]
pub enum Finalization {
    Applied,
    Deferred(Error),
}

#[derive(Debug)]
pub struct UploadOutcome {
    pub object: CommittedObject,
    /// This call's namespace effect as reported by the commit owner; `None` when the commit
    /// reply was lost and the outcome was recovered from the durable decision alone.
    pub mutation: Option<ObjectMutation>,
    pub finalization: Finalization,
}

impl UploadOutcome {
    /// Describe the published object, stamping the commit owner's outcome when it is known.
    pub(crate) fn describe(self, application_metadata: Vec<u8>) -> model::Result<ObjectInfo> {
        let object = ObjectInfo::from_blob(self.object, application_metadata)?;
        Ok(match self.mutation {
            Some(mutation) => object.with_mutation(mutation),
            None => object,
        })
    }
}

#[derive(Debug)]
pub struct AbortOutcome {
    pub decision: OperationDecision,
    pub finalization: Finalization,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReconcileBatch {
    /// Resume after this operation, or None when this scan returned no records.
    pub next_cursor: Option<OperationCursor>,
    pub scanned: usize,
    pub applied: usize,
}

pub struct Storage<M, B> {
    pub(crate) metadata: M,
    pub(crate) blob: B,
}

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    pub fn new(metadata: M, blob: B) -> Self {
        Self { metadata, blob }
    }
}

#[cfg(test)]
mod tests;
