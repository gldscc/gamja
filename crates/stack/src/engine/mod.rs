//! Generic, spec-agnostic idempotent reconcile engine core.
//!
//! Plans, diffs, applies a dependency DAG with bounded parallelism, prunes with
//! deletion policy enforcement, detects drift, and resumes safely after crashes
//! using a lease-fenced write-ahead journal.

pub mod apply;
pub mod digest;
pub mod driver;
pub mod error;
mod execute;
pub mod graph;
pub mod plan;
mod resume;
pub mod state;
pub mod types;

pub use apply::apply;
pub use digest::{canonical_json_bytes, canonical_json_digest};
pub use driver::{Driver, DriverRegistry, MutationFence};
pub use error::{DriverError, EngineError, GraphError, PlanError, StateError};
pub use graph::ResourceGraph;
pub use plan::{drift, plan};
pub use state::{
    DeploymentRecord, InventoryItem, JournalEntry, Lease, Pending, PendingOp, Retirement,
    StackStatePort, StackTarget,
};
pub use types::{
    AppliedChange, ApplyOptions, ApplyReport, Change, ChangeAction, ChangeReason,
    DEFAULT_CONCURRENCY, DEFAULT_LEASE_RENEW_INTERVAL, DEFAULT_LEASE_TTL, DeletionPolicy,
    DependencyBinding, Digest, DriftReport, FailedChange, FieldChange, FieldDiff, Live,
    PLAN_FORMAT_V1, PhysicalId, PhysicalName, Plan, PlanOptions, ReplaceStrategy, ResourceAddr,
    ResourceKind, ResourceNode,
};
