//! #889 review round 1: an enrolled agent binds every platform table it already holds before the
//! first new id is allocated, fails closed while any shard is hidden, and adopts a table with a
//! registered migration under its post-migration target schema.

use super::platform_id_tests::{Node, StubController, ensure, spec};
use contracts::table::{
    EmbeddedTableIdCatalog, EnsurePlatformTablesRequest, PlatformService, PlatformTableEnsurePort,
    TableId, TableIdAuthorityPort,
    platform_specs::{SQS_QUEUES_TABLE, sqs_queues_spec},
};
use model::{Error, Result};
use std::sync::Arc;
use tempfile::TempDir;

fn stub(ctrl: &Arc<StubController>) -> Arc<dyn TableIdAuthorityPort> {
    Arc::clone(ctrl) as Arc<dyn TableIdAuthorityPort>
}

/// Pre-upgrade local table A (and C) must be bound before an ensure that names only missing
/// table B allocates, so B can never take A's id.
#[test]
fn ensure_of_missing_table_adopts_every_local_platform_table_first() -> Result<()> {
    let dir = TempDir::new()?;
    let held = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        ensure(&tables, &["_gamja.sqs.attrs", "_gamja.sqs.inbox"])?
    };
    let ctrl = Arc::new(StubController::default());
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    let (b, created) = ensure(&tables, &["_gamja.sqs.outbox"])?[0];
    assert!(created);
    assert_eq!(ctrl.holder(held[0].0).as_deref(), Some("_gamja.sqs.attrs"));
    assert_eq!(ctrl.holder(held[1].0).as_deref(), Some("_gamja.sqs.inbox"));
    assert!(held.iter().all(|(id, _)| b > *id), "{b} vs {held:?}");
    assert_eq!(tables.list_tables()?.len(), 3);
    Ok(())
}

/// A fenced shard could hide a platform table or its id: ensure fails closed without allocating
/// (no binding, no local create), and recovers with the held id once every shard is back.
#[test]
fn ensure_fails_closed_while_any_shard_is_unhealthy() -> Result<()> {
    let dir = TempDir::new()?;
    let a = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        ensure(&tables, &["_gamja.sqs.attrs"])?[0].0
    };
    let ctrl = Arc::new(StubController::default());
    {
        let node = Node::open(dir.path())?;
        let tables = node.tables(stub(&ctrl));
        assert!(tables.shard_for_table(a)?.fence("test: hidden shard"));
        assert!(ensure(&tables, &["_gamja.sqs.attrs"]).is_err());
        assert!(ensure(&tables, &["_gamja.sqs.inbox"]).is_err());
        assert!(
            ctrl.bindings.lock().is_empty(),
            "allocated while a shard was hidden"
        );
    }
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    assert_eq!(ensure(&tables, &["_gamja.sqs.attrs"])?, vec![(a, false)]);
    let (b, _) = ensure(&tables, &["_gamja.sqs.inbox"])?[0];
    assert!(b > a);
    assert_eq!(tables.list_tables()?.len(), 2);
    Ok(())
}

fn ensure_queues(tables: &impl PlatformTableEnsurePort) -> Result<(TableId, bool)> {
    let reply = tables.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![sqs_queues_spec()],
    })?;
    Ok((reply.tables[0].table_id, reply.tables[0].created))
}

/// A V1 `_gamja.sqs.queues` is adopted under the canonical V2 key schema before the in-place
/// migration runs, so re-ensures (restart, other agents) stay idempotent; adoption triggered by
/// an unrelated ensure binds the same V2 target; a spec with no registered migration fails
/// closed before any local data is touched.
#[test]
fn v1_platform_table_is_adopted_under_its_migration_target() -> Result<()> {
    let dir = TempDir::new()?;
    let v1 = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        ensure(&tables, &[SQS_QUEUES_TABLE])?[0].0
    };
    let target = sqs_queues_spec().key_schema;
    let ctrl = Arc::new(StubController::default());
    {
        // An unrelated ensure binds the still-V1 local table under its V2 target.
        let node = Node::open(dir.path())?;
        let tables = node.tables(stub(&ctrl));
        ensure(&tables, &["_gamja.sqs.inbox"])?;
        let bound = ctrl.bindings.lock()[SQS_QUEUES_TABLE].clone();
        assert_eq!((bound.table_id(), bound.key_schema()), (v1, &target));
        assert_ne!(tables.get_table_schema(v1)?.key_schema, target);

        let mut conflicting = spec(SQS_QUEUES_TABLE, PlatformService::Sqs);
        conflicting.key_schema.partition_key.name = "other".into();
        let err = tables
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![conflicting],
            })
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err:?}");
        assert_ne!(tables.get_table_schema(v1)?.key_schema, target);

        assert_eq!(ensure_queues(&tables)?, (v1, false));
        assert_eq!(tables.get_table_schema(v1)?.key_schema, target);
    }
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    assert_eq!(ensure_queues(&tables)?, (v1, false));
    ensure(&tables, &["_gamja.sqs.outbox"])?;
    assert_eq!(ctrl.bindings.lock()[SQS_QUEUES_TABLE].key_schema(), &target);
    Ok(())
}
