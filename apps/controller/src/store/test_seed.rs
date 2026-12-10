//! Test-only catalog seeding for handler-level controller tests outside `crate::store`.

use super::{
    ControllerStore,
    snapshot::{CatalogSnapshotDelta, ControllerReadSnapshot},
};
use contracts::table::TableSchema;
use std::sync::Arc;

impl ControllerStore {
    /// Replace the read snapshot with a catalog holding exactly `tables`.
    pub(crate) fn seed_catalog_tables_for_test(&self, tables: Vec<TableSchema>) {
        let mut snapshot = ControllerReadSnapshot::default();
        snapshot.catalog.apply_delta(CatalogSnapshotDelta {
            upsert_tables: tables,
            ..Default::default()
        });
        self.snapshot.store(Arc::new(snapshot));
    }
}
