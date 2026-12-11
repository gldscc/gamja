//! Platform migration entry point and old checkpoint recovery.

use super::{
    specs::{
        MIGRATION_META_SUFFIX, MIGRATION_REL_SEQ_SUFFIX, MigrationControl, MigrationKind,
        MigrationPhase, MigrationRun, MigrationState, detect_migration,
    },
    sqs_arns::previous_sqs_spec,
};
use crate::{
    engine::{TableEngine, WriteContext, WriteOpKind},
    keys,
};
use contracts::table::{EnsurePlatformTableSpec, TableSchema};
use model::{Error, Result};

impl TableEngine {
    /// Verifies that an existing platform table matches `spec`, executing any registered
    /// recoverable schema migration (or completing an interrupted cleanup) in place on the
    /// same `TableId`.
    pub fn ensure_platform_table_migrated(
        &self,
        existing: &TableSchema,
        spec: &EnsurePlatformTableSpec,
    ) -> Result<TableSchema> {
        self.ensure_platform_table_migrated_with_control(
            existing,
            spec,
            MigrationControl::default(),
        )
    }

    pub(crate) fn ensure_platform_table_migrated_with_control(
        &self,
        existing: &TableSchema,
        spec: &EnsurePlatformTableSpec,
        control: MigrationControl,
    ) -> Result<TableSchema> {
        // A checkpoint written by an older binary must finish using its original
        // transform and target schema. Only then can the canonical ARN migration
        // start; partially applied old keys must never be mixed with new keys.
        if let Some((previous, prior_kind)) = previous_sqs_spec(spec) {
            let snap = self.store.snapshot()?;
            let raw = snap.get(&keys::meta_key(existing.id, MIGRATION_META_SUFFIX)?)?;
            drop(snap);
            if let Some(raw) = raw {
                let state = MigrationState::decode_bytes(&raw)?;
                if state.kind == prior_kind {
                    if !previous.matches_existing(existing)
                        && detect_migration(existing, spec).is_none()
                    {
                        return Err(Error::Corruption(
                            "prior SQS migration checkpoint does not match the persisted schema"
                                .into(),
                        ));
                    }
                    let previous = self.ensure_one_platform_migration(
                        existing,
                        &previous,
                        Some(prior_kind),
                        MigrationControl::default(),
                    )?;
                    return self.ensure_one_platform_migration(&previous, spec, None, control);
                }
                let expected = match prior_kind {
                    MigrationKind::SqsQueuesV1ToV2 => MigrationKind::SqsQueuesCanonicalArn,
                    MigrationKind::SqsMoveTasksV1ToV2 => MigrationKind::SqsMoveTasksCanonicalArn,
                    _ => {
                        return Err(Error::Corruption(
                            "unexpected prior SQS migration kind".into(),
                        ));
                    }
                };
                if state.kind != expected {
                    return Err(Error::Corruption(
                        "SQS migration checkpoint belongs to another table kind".into(),
                    ));
                }
            }
        }
        self.ensure_one_platform_migration(existing, spec, None, control)
    }

    pub(super) fn ensure_one_platform_migration(
        &self,
        existing: &TableSchema,
        spec: &EnsurePlatformTableSpec,
        recovery_kind: Option<MigrationKind>,
        control: MigrationControl,
    ) -> Result<TableSchema> {
        let meta_key = keys::meta_key(existing.id, MIGRATION_META_SUFFIX)?;
        if spec.matches_existing(existing) {
            let snap = self.store.snapshot()?;
            let Some(raw_state) = snap.get(&meta_key)? else {
                return Ok(existing.clone());
            };
            drop(snap);
            let state = MigrationState::decode_bytes(&raw_state)?;
            if state.phase != MigrationPhase::Cleanup
                || recovery_kind.is_some_and(|kind| kind != state.kind)
            {
                return Err(Error::Corruption(
                    format!(
                        "platform table '{}' matches target schema but migration state is {:?}",
                        spec.name, state.phase
                    )
                    .into(),
                ));
            }
            let ctx = WriteContext {
                table_id: existing.id,
                kind: WriteOpKind::MigrateTable,
            };
            self.bridge.before_write(&ctx)?;
            {
                let _ddl_guard = self.schema_catalog.lock_ddl();
                let _write_guard = self.lock_write_shard(existing.id);
                let rel_seq_key = keys::meta_key(existing.id, MIGRATION_REL_SEQ_SUFFIX)?;
                let mut run = MigrationRun {
                    table_id: existing.id,
                    kind: state.kind,
                    ctx: ctx.clone(),
                    meta_key,
                    next_rel_seq: self.next_mig_release_seq(existing.id, &rel_seq_key)?,
                    rel_seq_key,
                    control,
                };
                self.cleanup_migration_staging(&mut run)?;
            }
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            return Ok(existing.clone());
        }

        let Some(kind) = recovery_kind.or_else(|| detect_migration(existing, spec)) else {
            return Err(Error::Conflict(
                format!(
                    "platform table '{}' exists with conflicting schema",
                    spec.name
                )
                .into(),
            ));
        };

        let target_schema = spec.to_table_schema(existing.id, existing.created_at_ms)?;
        let ctx = WriteContext {
            table_id: existing.id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;

        {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(existing.id);
            let rel_seq_key = keys::meta_key(existing.id, MIGRATION_REL_SEQ_SUFFIX)?;
            let mut run = MigrationRun {
                table_id: existing.id,
                kind,
                ctx: ctx.clone(),
                meta_key,
                next_rel_seq: self.next_mig_release_seq(existing.id, &rel_seq_key)?,
                rel_seq_key,
                control,
            };
            self.run_platform_migration_locked(existing, &target_schema, &mut run)?;
        }
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(target_schema)
    }
}
