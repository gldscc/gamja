//! Resource driver port and registry for the generic reconcile engine.

use crate::engine::error::{DriverError, EngineError};
use crate::engine::types::{
    FieldDiff, Live, PhysicalId, ReplaceStrategy, ResourceKind, ResourceNode,
};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Service-specific resource driver port invoked by the reconcile engine.
///
/// Every mutating method must be safe under ensure-style retries, and `delete` must treat
/// an already-absent resource as success.
#[async_trait]
pub trait Driver: Send + Sync {
    /// Resource kind handled by this driver.
    fn kind(&self) -> ResourceKind;

    /// Observes the current live state of `node` (optionally using the last known `id`).
    async fn describe(
        &self,
        node: &ResourceNode,
        id: Option<&PhysicalId>,
    ) -> Result<Live, DriverError>;

    /// Pure field diff between `node.desired` and the observed `live` JSON representation.
    fn diff(&self, node: &ResourceNode, live: &Value) -> FieldDiff;

    /// Strategy used when an immutable field changes on a replaceable (non-data) resource.
    fn replace_strategy(&self) -> ReplaceStrategy;

    /// Creates the resource and returns its live [`PhysicalId`].
    async fn create(&self, node: &ResourceNode) -> Result<PhysicalId, DriverError>;

    /// Updates mutable fields on an existing resource in place.
    async fn update(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        diff: &FieldDiff,
    ) -> Result<(), DriverError>;

    /// Deletes an existing resource. An already-absent resource counts as success.
    async fn delete(&self, id: &PhysicalId) -> Result<(), DriverError>;
}

/// Registry mapping each [`ResourceKind`] to its single canonical [`Driver`] implementation.
#[derive(Default, Clone)]
pub struct DriverRegistry {
    drivers: BTreeMap<ResourceKind, Arc<dyn Driver>>,
}

impl DriverRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a driver for its declared [`Driver::kind`].
    pub fn register(&mut self, driver: Arc<dyn Driver>) {
        self.drivers.insert(driver.kind(), driver);
    }

    /// Builder-style driver registration.
    pub fn with_driver(mut self, driver: Arc<dyn Driver>) -> Self {
        self.register(driver);
        self
    }

    /// Looks up the driver for `kind`, failing closed if unregistered.
    pub fn get(&self, kind: ResourceKind) -> Result<&Arc<dyn Driver>, EngineError> {
        self.drivers
            .get(&kind)
            .ok_or(EngineError::MissingDriver(kind))
    }
}
