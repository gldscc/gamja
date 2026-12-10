//! #889 acceptance: the agent's cluster-mode `TableIdAuthorityPort` (`ControllerClient`) against
//! a real `ControllerNode`. The agent router reaches the catalog only through this port, so these
//! drive exactly the calls `MicroStoreTableRouter::ensure_platform_tables` issues (the DAG keeps
//! `gamja-agent` and `gamja-controller` from linking each other in one test binary).

use super::common::{build_single_node_cluster, enroll_peer, mk_admin, replica_id};
use super::platform_tables::{spawn_agent, sqs_spec, user_spec};
use contracts::{
    controller::PeerRole,
    table::{
        LocalTableIds, TableConflict, TableId, TableIdAuthorityPort, TableSchema,
        is_table_id_conflict,
    },
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use transport::{ControllerClient, CreateTableRequest};

const AGENTS: usize = 3;
const PLATFORM: [&str; 6] = [
    "_gamja.sqs.queues",
    "_gamja.sqs.messages",
    "_gamja.sqs.inbox",
    "_gamja.sqs.outbox",
    "_gamja.sqs.attrs",
    "_gamja.sqs.dead_letters",
];

/// Cluster mode never consults local ids: reading them is a test failure.
struct NoLocalIds;

impl LocalTableIds for NoLocalIds {
    fn table_id_floor(&self) -> Result<(u64, u64)> {
        Err(Error::InvalidArgument(
            "cluster mode must not read local ids".into(),
        ))
    }
}

fn platform_id(port: &dyn TableIdAuthorityPort, name: &str) -> Result<TableId> {
    port.platform_table_id(&sqs_spec(name, "pk"), &NoLocalIds)
}

fn schema(name: &str, id: u64) -> TableSchema {
    sqs_spec(name, "pk")
        .to_table_schema(TableId(id), 1)
        .expect("platform schema")
}

/// K=3 agents ensure the same platform tables concurrently (twice each, in different orders)
/// while the admin creates user tables through `/v1/ctrl/tables/create`: every agent sees one id
/// per name, re-ensures are idempotent, no call fails (zero `TableSchemaMismatch`), and platform
/// and user ids are pairwise unique.
#[test]
fn k3_agents_concurrent_platform_ensures_and_user_creates_get_unique_ids() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "tid-k3-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_tracker, _srv) = spawn_agent(&admin, &seeds, "tid-k3-data", replica_id(1))?;
    let agents = (0..AGENTS)
        .map(|i| Ok(enroll_peer(&admin, &seeds, PeerRole::Agent, &format!("tid-k3-{i}"))?.2))
        .collect::<Result<Vec<ControllerClient>>>()?;

    let (per_agent, user_ids) = std::thread::scope(|scope| {
        let ensures: Vec<_> = agents
            .iter()
            .enumerate()
            .map(|(k, agent)| {
                scope.spawn(move || -> Result<Vec<BTreeMap<String, TableId>>> {
                    let mut rounds = Vec::new();
                    for _ in 0..2 {
                        let mut ids = BTreeMap::new();
                        for step in 0..PLATFORM.len() {
                            let name = PLATFORM[(step + k * 2) % PLATFORM.len()];
                            ids.insert(name.to_owned(), platform_id(agent, name)?);
                        }
                        rounds.push(ids);
                    }
                    Ok(rounds)
                })
            })
            .collect();
        let users = scope.spawn(|| -> Result<Vec<TableId>> {
            (0..4)
                .map(|i| {
                    Ok(admin
                        .create_table(&CreateTableRequest {
                            spec: user_spec(&format!("tid_k3_user_{i}")),
                            initial_partitions: 1,
                        })?
                        .schema
                        .id)
                })
                .collect()
        });
        let per_agent = ensures
            .into_iter()
            .map(|h| h.join().expect("agent thread"))
            .collect::<Result<Vec<_>>>();
        (per_agent, users.join().expect("user thread"))
    });
    let (per_agent, user_ids) = (per_agent?, user_ids?);

    let reference = &per_agent[0][0];
    assert_eq!(reference.len(), PLATFORM.len());
    for rounds in &per_agent {
        for ids in rounds {
            assert_eq!(ids, reference, "agents disagree or re-ensure moved an id");
        }
    }
    let mut all: Vec<TableId> = reference.values().copied().collect();
    all.extend(&user_ids);
    let unique: BTreeSet<TableId> = all.iter().copied().collect();
    assert_eq!(unique.len(), all.len(), "duplicate ids: {all:?}");

    // Adopting the bound ids (an agent restart) stays idempotent through the port.
    let bound: Vec<TableSchema> = reference
        .iter()
        .map(|(n, id)| schema(n, id.get()))
        .collect();
    for agent in &agents {
        TableIdAuthorityPort::adopt_platform_tables(agent, &bound)?;
    }
    node.shutdown()
}

/// While the controller is down an enrolled agent cannot obtain or adopt an id (fail closed, no
/// local fallback); once the controller is back the already-bound id is returned unchanged and
/// new ids continue strictly above it.
#[test]
fn controller_unreachable_fails_closed_then_recovers_with_the_bound_id() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "tid-down-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, agent) = enroll_peer(&admin, &seeds, PeerRole::Agent, "tid-down-agent")?;
    let a = platform_id(&agent, "_gamja.sqs.queues")?;
    node.shutdown()?;

    assert!(platform_id(&agent, "_gamja.sqs.messages").is_err());
    let adopt =
        TableIdAuthorityPort::adopt_platform_tables(&agent, &[schema("_gamja.sqs.inbox", 900)]);
    assert!(adopt.is_err());
    assert!(agent.user_table_id(&NoLocalIds).is_err());

    let node = ControllerNode::start(cfg)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let b = loop {
        match platform_id(&agent, "_gamja.sqs.messages") {
            Ok(id) => break id,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(err) => return Err(err),
        }
    };
    assert!(b > a, "{b:?} vs {a:?}");
    assert_eq!(platform_id(&agent, "_gamja.sqs.queues")?, a);
    // The id offered while down was never recorded.
    assert!(platform_id(&agent, "_gamja.sqs.inbox")? > b);
    node.shutdown()
}

/// End-to-end adoption through the port: on-disk ids bind unchanged and idempotently, later
/// allocations land above them, and a conflicting id or key schema fails closed.
#[test]
fn adoption_binds_existing_ids_and_conflicts_fail_closed_through_the_port() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "tid-adopt-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, a1) = enroll_peer(&admin, &seeds, PeerRole::Agent, "tid-adopt-1")?;
    let (_, _, a2) = enroll_peer(&admin, &seeds, PeerRole::Agent, "tid-adopt-2")?;
    let port: [&dyn TableIdAuthorityPort; 2] = [&a1, &a2];

    let local = [
        schema("_gamja.sqs.queues", 5),
        schema("_gamja.sqs.messages", 6),
    ];
    port[0].adopt_platform_tables(&local)?;
    port[1].adopt_platform_tables(&local)?;
    assert_eq!(platform_id(port[1], "_gamja.sqs.queues")?, TableId(5));
    let c = platform_id(port[1], "_gamja.sqs.inbox")?;
    assert!(c > TableId(6), "{c:?}");

    let moved = port[0]
        .adopt_platform_tables(&[schema("_gamja.sqs.queues", 9)])
        .unwrap_err();
    assert!(is_table_id_conflict(&moved), "{moved:?}");
    let stolen = port[1]
        .adopt_platform_tables(&[schema("_gamja.sqs.outbox", 6)])
        .unwrap_err();
    assert!(is_table_id_conflict(&stolen), "{stolen:?}");

    let rekeyed = sqs_spec("_gamja.sqs.queues", "namespace");
    let mismatch = port[0]
        .platform_table_id(&rekeyed, &NoLocalIds)
        .unwrap_err();
    assert_eq!(
        TableConflict::of(&mismatch),
        Some(TableConflict::TableSchemaMismatch),
        "{mismatch:?}"
    );
    assert!(platform_id(port[0], "_gamja.sqs.outbox")? > c);
    node.shutdown()
}
