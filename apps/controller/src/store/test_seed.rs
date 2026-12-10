//! Test-only catalog seeding for handler-level controller tests outside `crate::store`.

use super::{ControllerStore, snapshot::CatalogSnapshotDelta};
use contracts::table::TableSchema;
use std::sync::Arc;

impl ControllerStore {
    /// Replace the catalog in the read snapshot with exactly `tables`, preserving Raft metadata.
    pub(crate) fn seed_catalog_tables_for_test(&self, tables: Vec<TableSchema>) {
        let mut snapshot = (**self.snapshot.load()).clone();
        snapshot.catalog = Default::default();
        snapshot.catalog.apply_delta(CatalogSnapshotDelta {
            upsert_tables: tables,
            ..Default::default()
        });
        self.snapshot.store(Arc::new(snapshot));
    }
}
