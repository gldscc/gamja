use super::*;
use arc_swap::ArcSwapOption;
use model::DatasetId;
use std::{
    net::Ipv4Addr,
    sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

const TEST_TOKEN: &str = "agent-pool-arcswap-test-token-32b";

fn ep(name: &str, r: u8, port: u16, pri: bool) -> AgentEndpoint {
    AgentEndpoint {
        node_id: name.into(),
        replica_id: Some(ReplicaId([r; 16])),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        is_primary: pri,
        ready: true,
    }
}

#[test]
fn agent_pool_arcswap_topology_and_cached_client_convergence() -> Result<()> {
    let pool = AgentPool::direct(
        ep("agent-0", 1, 17100, true),
        AgentPoolConfig::loopback(TEST_TOKEN),
    )?;
    let group = ReplicaGroupId([7; 16]);
    let bar = Arc::new(Barrier::new(5));
    thread::scope(|s| {
        for _ in 0..4 {
            let (p, b) = (pool.clone(), bar.clone());
            s.spawn(move || {
                b.wait();
                let mut last = 0;
                for _ in 0..256 {
                    let g = p.generation();
                    assert!(
                        g >= last
                            && p.group_endpoint(group).unwrap().ready
                            && !p.endpoints().is_empty()
                    );
                    last = g;
                }
            });
        }
        bar.wait();
        for rev in 1..=64u64 {
            let port = 17100 + rev as u16;
            let gs = [ReplicaGroupRecord {
                group_id: group,
                leader_replica: ReplicaId([2; 16]),
                term: contracts::replication::AuthorityTerm(rev),
                members: vec![ReplicaId([1; 16]), ReplicaId([2; 16])],
                erasure: None,
                last_promotion_ms: rev,
                sub_quorum_fail_closed: false,
            }];
            pool.replace_topology(
                rev,
                vec![
                    ep("agent-a", 1, port, true),
                    ep("agent-b", 2, port + 100, false),
                ],
                &gs,
            )
            .unwrap();
        }
    });
    assert_eq!(
        (
            pool.revision(),
            pool.generation(),
            pool.group_endpoint(group)?.node_id.as_str()
        ),
        (64, 65, "agent-b")
    );

    let p2 = AgentPool::direct(
        ep("agent-1", 1, 17200, true),
        AgentPoolConfig::loopback(TEST_TOKEN),
    )?;
    assert!(
        p2.pooled_objects(None, Some("user"))?
            .cached
            .load()
            .is_none()
    );
    assert!(
        p2.pooled_state("ns")?.cached.load().is_none()
            && p2.pooled_files(Some(DatasetId(1))).cached.load().is_none()
    );
    assert!(
        p2.pooled_catalog().cached.load().is_none() && p2.pooled_agent().cached.load().is_none()
    );

    let (cache, builds, bar2): (CachedClient<usize>, _, _) = (
        Arc::new(ArcSwapOption::empty()),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Barrier::new(8)),
    );
    let res: Vec<Arc<usize>> = thread::scope(|s| {
        (0..8)
            .map(|_| {
                let (p, c, b, cnt) = (p2.clone(), cache.clone(), bar2.clone(), builds.clone());
                s.spawn(move || {
                    b.wait();
                    resolve_cached(&p, &c, || Ok(cnt.fetch_add(1, Ordering::SeqCst) + 1)).unwrap()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    });
    assert!(res.iter().all(|x| Arc::ptr_eq(&res[0], x)));

    let ((etx, erx), (ptx, prx)) = (mpsc::channel(), mpsc::channel());
    cache.store(None);
    let (cs, ps) = (cache.clone(), p2.clone());
    let slow = thread::spawn(move || {
        resolve_cached(&ps, &cs, || {
            etx.send(()).unwrap();
            prx.recv().unwrap();
            Ok(111)
        })
        .unwrap()
    });
    erx.recv().unwrap();
    p2.replace_endpoints(1, vec![ep("agent-2", 2, 17201, true)])?;
    assert_eq!(*resolve_cached(&p2, &cache, || Ok(222))?, 222);
    ptx.send(()).unwrap();
    assert_eq!(
        (
            *slow.join().unwrap(),
            cache.load().as_ref().unwrap().0,
            *cache.load().as_ref().unwrap().1
        ),
        (222, 2, 222)
    );
    Ok(())
}

#[derive(Default)]
struct MemShieldState(parking_lot::Mutex<BTreeMap<String, Vec<u8>>>);

impl contracts::StateStore for MemShieldState {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self.0.lock().get(key).cloned().map(bytes::Bytes::from))
    }

    fn read_inline(&self, visit: &mut contracts::state::RecordVisit<'_>) -> Result<()> {
        visit(&|key| self.load(key))
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.0.lock().insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().remove(key);
        Ok(())
    }

    fn list(
        &self,
        _prefix: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<contracts::StatePage> {
        Ok(contracts::StatePage {
            keys: Vec::new(),
            next_cursor: None,
        })
    }

    fn apply(&self, changes: &[contracts::StateMutation]) -> Result<()> {
        let mut map = self.0.lock();
        for change in changes {
            match &change.value {
                Some(v) => {
                    map.insert(change.key.clone(), v.clone());
                }
                None => {
                    map.remove(&change.key);
                }
            }
        }
        Ok(())
    }
}

fn sample_quarantine_entry(principal_id: &str) -> contracts::security_shield::QuarantinedPrincipal {
    contracts::security_shield::QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: principal_id.to_owned(),
            reason: "test-quarantine".to_owned(),
            worm_lock_id: None,
        },
        incident_id: format!("inc-{principal_id}"),
        quarantined_at_ms: 42,
        quarantined_by: "controller".to_owned(),
    }
}

#[test]
fn shield_state_client_reuses_cached_connection_and_rebuilds_on_topology_and_tls_reload()
-> Result<()> {
    use crate::{
        MultiplexServices, ServerConfig, StateServices, start_multiplex, start_multiplex_tls,
        tests::mtls_pair,
    };
    use contracts::{
        QuarantineSet, StateStore,
        security_shield::{QUARANTINE_LIST_KEY, SHIELD_STATE_NS},
    };
    use pki::PeerRole;

    let shield_a = Arc::new(MemShieldState::default());
    shield_a.save(
        QUARANTINE_LIST_KEY,
        &serde_json::to_vec(&vec![sample_quarantine_entry("alice")]).unwrap(),
    )?;
    let srv_a = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default()
            .with_state(StateServices::new().with_namespace(SHIELD_STATE_NS, shield_a.clone())),
    )?;

    let shield_b = Arc::new(MemShieldState::default());
    shield_b.save(
        QUARANTINE_LIST_KEY,
        &serde_json::to_vec(&vec![sample_quarantine_entry("bob")]).unwrap(),
    )?;
    let srv_b = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default()
            .with_state(StateServices::new().with_namespace(SHIELD_STATE_NS, shield_b.clone())),
    )?;

    let ep_a = ep("agent-a", 1, srv_a.address().port(), true);
    let ep_b = ep("agent-b", 2, srv_b.address().port(), true);
    let pool = AgentPool::direct(ep_a.clone(), AgentPoolConfig::loopback(TEST_TOKEN))?;
    let cloned_pool = pool.clone();

    // Lazily uninitialized until first quarantine poll.
    assert!(pool.inner.shield_state.load().is_none());

    // Repeated load_quarantine_list & sync_quarantine_set calls across pool clones reuse the
    // exact same cached Arc<StateClient> and underlying keep-alive connection.
    let quarantine = QuarantineSet::default();
    let first = pool.load_quarantine_list()?.expect("agent-a list");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].target.principal_id, "alice");
    let slot_gen1 = pool.inner.shield_state.load_full().expect("cached gen 1");
    let conn_gen1 = pool
        .inner
        .primary_connection
        .load_full()
        .expect("cached primary conn gen 1");
    assert_eq!(slot_gen1.0, 1);
    assert!(conn_gen1.1.rpc().is_tcp_mux_active());

    let synced = cloned_pool
        .sync_quarantine_set(&quarantine)?
        .expect("synced agent-a list");
    assert_eq!(synced.len(), 1);
    assert!(quarantine.is_quarantined("alice"));
    let slot_gen1_hit = pool
        .inner
        .shield_state
        .load_full()
        .expect("cached gen 1 hit");
    assert_eq!(slot_gen1_hit.0, 1);
    assert!(Arc::ptr_eq(&slot_gen1.1, &slot_gen1_hit.1));
    assert!(slot_gen1.1.shares_connection(&slot_gen1_hit.1));
    // Other primary clients on the same pool generation multiplex over the shared primary transport.
    assert!(
        slot_gen1
            .1
            .shares_connection(&pool.state_client("identity")?)
    );

    // Revision-only update with unchanged endpoints keeps generation and cached client intact.
    pool.replace_endpoints(1, vec![ep_a])?;
    assert_eq!(pool.generation(), 1);
    let _ = pool.load_quarantine_list()?;
    let slot_gen1_same = pool.inner.shield_state.load_full().expect("still gen 1");
    assert!(Arc::ptr_eq(&slot_gen1.1, &slot_gen1_same.1));

    // Topology failover bumps generation, evicts stale cached client, closes dead primary
    // sessions immediately, and transparently rebuilds against agent-b on the next poll.
    pool.replace_topology(2, vec![ep_b], &[])?;
    assert_eq!(pool.generation(), 2);
    assert!(pool.inner.shield_state.load().is_none());
    assert!(!conn_gen1.1.rpc().is_tcp_mux_active());

    let second = pool
        .sync_quarantine_set(&quarantine)?
        .expect("agent-b list");
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].target.principal_id, "bob");
    assert!(!quarantine.is_quarantined("alice"));
    assert!(quarantine.is_quarantined("bob"));

    let slot_gen2 = pool.inner.shield_state.load_full().expect("cached gen 2");
    assert_eq!(slot_gen2.0, 2);
    assert!(!Arc::ptr_eq(&slot_gen1.1, &slot_gen2.1));
    assert!(!slot_gen1.1.shares_connection(&slot_gen2.1));

    // Subsequent poll on gen 2 reuses the rebuilt client.
    let _ = pool.load_quarantine_list()?;
    let slot_gen2_hit = pool
        .inner
        .shield_state
        .load_full()
        .expect("cached gen 2 hit");
    assert!(Arc::ptr_eq(&slot_gen2.1, &slot_gen2_hit.1));

    srv_a.shutdown()?;
    srv_b.shutdown()?;

    // mTLS live reload: invalid PEM fails closed without bumping generation or evicting cache;
    // valid reload bumps generation, evicts old client, and rebuilds with fresh TLS credentials.
    let pair1 = mtls_pair("shield-pool-ca-1", PeerRole::Agent, PeerRole::GatewayS3)?;
    let pair2 = mtls_pair("shield-pool-ca-2", PeerRole::Agent, PeerRole::GatewayS3)?;
    let mtls_shield = Arc::new(MemShieldState::default());
    mtls_shield.save(
        QUARANTINE_LIST_KEY,
        &serde_json::to_vec(&vec![sample_quarantine_entry("carol")]).unwrap(),
    )?;
    let mtls_srv = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default()
            .with_state(StateServices::new().with_namespace(SHIELD_STATE_NS, mtls_shield.clone())),
        &pair1.srv_cert,
        &pair1.srv_key,
        &pair1.ca_pem,
    )?;

    let mtls_pool = AgentPool::direct(
        ep("agent-mtls", 3, mtls_srv.address().port(), true),
        AgentPoolConfig::mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?,
    )?;
    let mtls_first = mtls_pool.load_quarantine_list()?.expect("mtls list 1");
    assert_eq!(mtls_first[0].target.principal_id, "carol");
    let mtls_c1 = mtls_pool.shield_state_client()?;
    let mtls_c1_hit = mtls_pool.shield_state_client()?;
    let mtls_conn1 = mtls_pool
        .inner
        .primary_connection
        .load_full()
        .expect("cached mtls primary conn");
    assert!(Arc::ptr_eq(&mtls_c1, &mtls_c1_hit));
    assert!(mtls_c1.shares_connection(&mtls_c1_hit));
    assert!(mtls_conn1.1.rpc().is_quic_active() || mtls_conn1.1.rpc().is_tcp_mux_active());

    assert!(mtls_pool.reload_tls(b"bad", b"bad", b"bad").is_err());
    assert_eq!(mtls_pool.generation(), 1);
    assert!(Arc::ptr_eq(&mtls_c1, &mtls_pool.shield_state_client()?));

    mtls_srv.reload_tls(&pair2.srv_cert, &pair2.srv_key, &pair2.ca_pem)?;
    mtls_pool.reload_tls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
    assert_eq!(mtls_pool.generation(), 2);
    assert!(mtls_pool.inner.shield_state.load().is_none());
    // Live TLS rotation evicts cache slots without forcibly aborting healthy in-flight sessions.
    assert!(mtls_conn1.1.rpc().is_quic_active() || mtls_conn1.1.rpc().is_tcp_mux_active());

    let mtls_second = mtls_pool.load_quarantine_list()?.expect("mtls list 2");
    assert_eq!(mtls_second[0].target.principal_id, "carol");
    let mtls_c2 = mtls_pool.shield_state_client()?;
    assert!(!Arc::ptr_eq(&mtls_c1, &mtls_c2));
    assert!(!mtls_c1.shares_connection(&mtls_c2));
    assert!(Arc::ptr_eq(&mtls_c2, &mtls_pool.shield_state_client()?));

    mtls_srv.shutdown()?;
    Ok(())
}

#[test]
fn agent_pool_peer_connections_share_across_table_and_agent_and_refresh_on_generation_and_evict()
-> Result<()> {
    use crate::tests::mtls_pair;
    use pki::PeerRole;

    let addr_a = SocketAddr::from((Ipv4Addr::LOCALHOST, 17_801));
    let addr_b = SocketAddr::from((Ipv4Addr::LOCALHOST, 17_802));
    let group_b = ReplicaGroupId([9; 16]);
    let pair1 = mtls_pair("peer-conn-ca-1", PeerRole::Agent, PeerRole::GatewayTable)?;
    let pair2 = mtls_pair("peer-conn-ca-2", PeerRole::Agent, PeerRole::GatewayTable)?;

    let pool = AgentPool::new(
        vec![
            ep("agent-a", 1, addr_a.port(), true),
            ep("agent-b", 2, addr_b.port(), false),
        ],
        AgentPoolConfig::mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?,
    )?;
    pool.replace_group_leaders(
        1,
        &[ReplicaGroupRecord {
            group_id: group_b,
            leader_replica: ReplicaId([2; 16]),
            term: contracts::replication::AuthorityTerm(1),
            members: vec![ReplicaId([2; 16])],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        }],
    )?;
    let gen1 = pool.generation();

    // Repeated table_client_at / table_client_for_group / agent_client_for share cached connections.
    let ta1 = pool.table_client_at(addr_a)?;
    let ta2 = pool.table_client_at(addr_a)?;
    let tb1 = pool.table_client_at(addr_b)?;
    let tb_grp = pool.table_client_for_group(group_b)?;
    let aa1 = pool.agent_client_for("agent-a")?;
    let aa2 = pool.agent_client_for("agent-a")?;
    let ab1 = pool.agent_client_for("agent-b")?;

    assert!(ta1.shares_connection(&ta2));
    assert!(tb1.shares_connection(&tb_grp));
    assert!(!ta1.shares_connection(&tb1));
    assert!(aa1.shares_connection(&aa2));
    assert!(!aa1.shares_connection(&ab1));
    assert_eq!(pool.peer_connection_cache_len(), 2);

    // Explicit eviction removes only the evicted peer and forces a fresh connection on next call.
    pool.evict_peer_connection(addr_a);
    assert_eq!(pool.peer_connection_cache_len(), 1);
    let ta_after_evict = pool.table_client_at(addr_a)?;
    assert!(!ta1.shares_connection(&ta_after_evict));
    assert!(tb1.shares_connection(&pool.table_client_at(addr_b)?));

    // Topology change bumps generation and refreshes peer_connections cleanly.
    pool.replace_endpoints(
        2,
        vec![
            ep("agent-a", 1, addr_a.port(), true),
            ep("agent-b", 2, addr_b.port(), false),
            ep("agent-c", 3, 17_803, false),
        ],
    )?;
    assert!(pool.generation() > gen1);
    assert_eq!(pool.peer_connection_cache_len(), 0);
    let ta_topo = pool.table_client_at(addr_a)?;
    let aa_topo = pool.agent_client_for("agent-a")?;
    assert!(!ta_after_evict.shares_connection(&ta_topo));
    assert!(!aa1.shares_connection(&aa_topo));

    // Live mTLS reload bumps generation and refreshes peer_connections cleanly.
    let gen_before_tls = pool.generation();
    pool.reload_tls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
    assert!(pool.generation() > gen_before_tls);
    assert_eq!(pool.peer_connection_cache_len(), 0);
    let ta_tls = pool.table_client_at(addr_a)?;
    let aa_tls = pool.agent_client_for("agent-a")?;
    assert!(!ta_topo.shares_connection(&ta_tls));
    assert!(!aa_topo.shares_connection(&aa_tls));
    assert!(ta_tls.shares_connection(&pool.table_client_at(addr_a)?));

    // Peer connection cache stays bounded to DEFAULT_PEER_CONNECTION_CACHE_CAPACITY (256).
    for offset in 0..300u16 {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000 + offset));
        let _ = pool.table_client_at(addr)?;
    }
    assert!(pool.peer_connection_cache_len() <= DEFAULT_PEER_CONNECTION_CACHE_CAPACITY);
    Ok(())
}
