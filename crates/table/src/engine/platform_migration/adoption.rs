//! Pure adoption target for existing platform tables (#889): the schema a local table must be
//! bound under in the `TableId` authority, computed before any local data is touched.

use super::specs::detect_migration;
use crate::engine::TableEngine;
use contracts::table::{
    EnsurePlatformTableSpec, TableSchema, platform_specs::sqs_platform_table_specs,
};
use model::{Error, Result};

/// Canonical spec of a platform table that has a registered in-place migration.
fn registered_migration_spec(name: &str) -> Option<EnsurePlatformTableSpec> {
    sqs_platform_table_specs()
        .into_iter()
        .find(|spec| spec.name == name)
}

impl TableEngine {
    /// Schema an existing on-disk platform table is adopted under: `existing` when it already
    /// matches `spec`, the post-migration target when a registered migration upgrades it, and a
    /// fail-closed conflict otherwise. Never mutates local data, so a rejected adoption leaves
    /// the table untouched and the authority only ever records the canonical target key schema.
    ///
    /// With `spec = None` (a local table outside the current ensure) the canonical spec of a
    /// registered migration is used when one exists, so later ensures of that table request the
    /// same binding; any other table is adopted as it is on disk.
    pub fn platform_adoption_schema(
        existing: &TableSchema,
        spec: Option<&EnsurePlatformTableSpec>,
    ) -> Result<TableSchema> {
        let (spec, requested) = match spec {
            Some(spec) => (spec.clone(), true),
            None => match registered_migration_spec(&existing.name) {
                Some(spec) => (spec, false),
                None => return Ok(existing.clone()),
            },
        };
        if spec.matches_existing(existing) {
            return Ok(existing.clone());
        }
        if detect_migration(existing, &spec).is_some() {
            return spec.to_table_schema(existing.id, existing.created_at_ms);
        }
        if !requested {
            return Ok(existing.clone());
        }
        Err(Error::Conflict(
            format!(
                "platform table '{}' exists with conflicting schema",
                spec.name
            )
            .into(),
        ))
    }
}
