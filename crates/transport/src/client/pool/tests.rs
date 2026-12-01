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
