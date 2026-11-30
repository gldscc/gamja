use super::*;
use crate::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    server::{CatalogServices, MultiplexServices, ServerConfig, start_multiplex},
};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    mpsc,
};
use std::time::Instant;

const TEST_TOKEN: &str = "catalog-client-test-token-32bytes";

struct CountingCatalog {
    containers: Mutex<Vec<Container>>,
    next_dataset: AtomicU64,
    resolve_calls: AtomicUsize,
    enter_calls: AtomicUsize,
    active_leases: Arc<AtomicUsize>,
    dropped_to_zero: Arc<AtomicBool>,
    reject_delete_if_active: AtomicBool,
    release_blocker: Mutex<Option<mpsc::Receiver<()>>>,
}

impl CountingCatalog {
    fn new(initial: Vec<Container>) -> Self {
        Self {
            containers: Mutex::new(initial),
            next_dataset: AtomicU64::new(100),
            resolve_calls: AtomicUsize::new(0),
            enter_calls: AtomicUsize::new(0),
            active_leases: Arc::new(AtomicUsize::new(0)),
            dropped_to_zero: Arc::new(AtomicBool::new(false)),
            reject_delete_if_active: AtomicBool::new(false),
            release_blocker: Mutex::new(None),
        }
    }
}

struct CountingLease {
    active: Arc<AtomicUsize>,
    dropped_to_zero: Arc<AtomicBool>,
    blocker: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Drop for CountingLease {
    fn drop(&mut self) {
        if let Some(rx) = self.blocker.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.dropped_to_zero.store(true, Ordering::SeqCst);
        }
    }
}

impl Directory for CountingCatalog {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        Ok(self
            .containers
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }

    fn create(&self, request: Create) -> Result<Container> {
        let mut list = self.containers.lock().unwrap();
        if list
            .iter()
            .any(|c| c.kind == request.kind && c.name == request.name)
        {
            return Err(Error::Conflict("exists".into()));
        }
        let ds = self.next_dataset.fetch_add(1, Ordering::SeqCst);
        let c = Container {
            kind: request.kind,
            name: request.name.clone(),
            id: request.name,
            dataset: ds,
            revision: 1,
            slot: 0,
            read_only: request.read_only,
        };
        list.push(c.clone());
        Ok(c)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        if self.reject_delete_if_active.load(Ordering::SeqCst)
            && self.active_leases.load(Ordering::SeqCst) > 0
        {
            return Err(Error::Conflict("active lease blocks delete".into()));
        }
        let mut list = self.containers.lock().unwrap();
        let pos = list
            .iter()
            .position(|c| c.kind == kind && c.name == name)
            .ok_or(Error::NotFound)?;
        if list[pos].revision != revision {
            return Err(Error::Conflict("revision mismatch".into()));
        }
        list.remove(pos);
        Ok(())
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let list = self.containers.lock().unwrap();
        if !list.iter().any(|c| c.dataset == dataset.0) {
            return Err(Error::NotFound);
        }
        self.enter_calls.fetch_add(1, Ordering::SeqCst);
        self.active_leases.fetch_add(1, Ordering::SeqCst);
        let blocker = self.release_blocker.lock().unwrap().take();
        Ok(Box::new(CountingLease {
            active: Arc::clone(&self.active_leases),
            dropped_to_zero: Arc::clone(&self.dropped_to_zero),
            blocker: Mutex::new(blocker),
        }))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.resolve_calls.fetch_add(1, Ordering::SeqCst);
        self.containers
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.kind == Kind::Bucket && c.name == name)
            .map(|c| DatasetId(c.dataset))
            .ok_or(Error::NotFound)
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

fn test_bucket(name: &str, dataset: u64) -> Container {
    Container {
        kind: Kind::Bucket,
        name: name.into(),
        id: name.into(),
        dataset,
        revision: 1,
        slot: 0,
        read_only: false,
    }
}

#[test]
fn shared_lease_coalesces_concurrent_requests_and_releases_after_grace() -> Result<()> {
    let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
    let srv = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
    )?;

    let client = CatalogClient::with_timings(
        ClientConfig::new(srv.address(), TEST_TOKEN),
        None,
        CatalogTimings {
            resolve_ttl: Duration::from_secs(2),
            lease_ttl_ms: 500,
            grace_period: Duration::from_millis(60),
        },
    )?;

    // 16 concurrent threads acquire a shared lease -> 1 remote CMD_LEASE_ENTER RPC.
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let c = client.clone();
            let b = Arc::clone(&barrier);
            std::thread::spawn(move || {
                b.wait();
                c.enter_shared(DatasetId(10))
            })
        })
        .collect();

    let mut leases = Vec::with_capacity(16);
    for h in handles {
        leases.push(h.join().unwrap()?);
    }
    assert_eq!(catalog.enter_calls.load(Ordering::SeqCst), 1);
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

    // Dropping 15 leaves 1 active ref -> remote lease stays held.
    leases.truncate(1);
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

    // Dropping final ref enters short grace period; re-entering within grace reuses lease.
    leases.clear();
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);
    let reused = client.enter_shared(DatasetId(10))?;
    assert_eq!(catalog.enter_calls.load(Ordering::SeqCst), 1);
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

    // Once dropped and grace period elapses, background maintainer releases remote lease.
    drop(reused);
    assert!(
        wait_until(Duration::from_secs(2), || {
            catalog.active_leases.load(Ordering::SeqCst) == 0
        }),
        "expected shared lease to release after grace period"
    );

    // Also verify PooledCatalogClient::enter uses coalesced SharedDatasetLease.
    let pool = AgentPool::direct(
        AgentEndpoint::direct(srv.address()),
        AgentPoolConfig::loopback(TEST_TOKEN),
    )?;
    let pooled = pool.pooled_catalog();
    let before_enters = catalog.enter_calls.load(Ordering::SeqCst);
    let g1 = pooled.enter(DatasetId(10))?;
    let g2 = pooled.enter(DatasetId(10))?;
    assert_eq!(
        catalog.enter_calls.load(Ordering::SeqCst),
        before_enters + 1
    );
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);
    drop(g1);
    drop(g2);
    drop(pooled);
    assert!(wait_until(Duration::from_secs(2), || {
        catalog.active_leases.load(Ordering::SeqCst) == 0
    }));
    Ok(())
}

#[test]
fn shared_lease_renews_in_background_while_active() -> Result<()> {
    let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
    let srv = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
    )?;

    let client = CatalogClient::with_timings(
        ClientConfig::new(srv.address(), TEST_TOKEN),
        None,
        CatalogTimings {
            resolve_ttl: Duration::from_secs(2),
            lease_ttl_ms: 120,
            grace_period: Duration::from_millis(60),
        },
    )?;

    let lease = client.enter_shared(DatasetId(10))?;
    assert_eq!(catalog.enter_calls.load(Ordering::SeqCst), 1);
    catalog.dropped_to_zero.store(false, Ordering::SeqCst);

    assert!(
        wait_until(Duration::from_secs(2), || {
            catalog.enter_calls.load(Ordering::SeqCst) >= 2
        }),
        "expected background renewal while lease is active"
    );
    // Overlap-enter before release-old means active_leases never drops to 0 while held.
    assert!(!catalog.dropped_to_zero.load(Ordering::SeqCst));
    assert!(catalog.active_leases.load(Ordering::SeqCst) >= 1);

    drop(lease);
    assert!(wait_until(Duration::from_secs(2), || {
        catalog.active_leases.load(Ordering::SeqCst) == 0
    }));
    Ok(())
}

#[test]
fn resolution_cache_ttl_and_mutation_invalidation_and_delete_releases_lease() -> Result<()> {
    let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
    catalog
        .reject_delete_if_active
        .store(true, Ordering::SeqCst);
    let srv = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
    )?;

    let client = CatalogClient::with_timings(
        ClientConfig::new(srv.address(), TEST_TOKEN),
        None,
        CatalogTimings {
            resolve_ttl: Duration::from_millis(90),
            lease_ttl_ms: 5_000,
            grace_period: Duration::from_secs(5),
        },
    )?;

    // Warm resolution cache: 1 RPC for repeated hits.
    assert_eq!(client.bucket("alpha")?, DatasetId(10));
    assert_eq!(client.bucket("alpha")?, DatasetId(10));
    assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 1);

    // Acquire and drop shared lease (now sitting idle in 5s grace).
    let lease = client.enter_shared(DatasetId(10))?;
    drop(lease);
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);

    // TTL expiry triggers fresh RPC.
    #[allow(clippy::disallowed_methods)]
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(client.bucket("alpha")?, DatasetId(10));
    assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 2);

    // delete() immediately invalidates resolution cache AND releases the idle shared lease
    // before sending CMD_DELETE (verified by reject_delete_if_active = true).
    client.delete(Kind::Bucket, "alpha", 1)?;
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 0);

    // Resolution cache was invalidated, so bucket() returns NotFound (not stale DatasetId(10)).
    assert!(matches!(client.bucket("alpha"), Err(Error::NotFound)));
    assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 3);

    // Recreate under same name: create() invalidates cache and subsequent resolve returns new ID.
    let created = client.create(Create {
        kind: Kind::Bucket,
        name: "alpha".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
    })?;
    assert_eq!(client.bucket("alpha")?, DatasetId(created.dataset));
    assert_eq!(catalog.resolve_calls.load(Ordering::SeqCst), 4);
    Ok(())
}

#[test]
fn drop_on_tokio_reactor_thread_never_blocks_for_remote_release() -> Result<()> {
    let catalog = Arc::new(CountingCatalog::new(vec![test_bucket("alpha", 10)]));
    let (tx, rx) = mpsc::channel();
    *catalog.release_blocker.lock().unwrap() = Some(rx);
    let srv = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_catalog(CatalogServices::new(catalog.clone())),
    )?;

    let client = CatalogClient::with_config(ClientConfig::new(srv.address(), TEST_TOKEN))?;
    let raw_lease = client.enter(DatasetId(10))?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        // Drop RemoteCatalogLease directly on the single-threaded Tokio reactor.
        // If Drop executed a blocking RPC here, this would stall until rx times out (5s).
        let started = Instant::now();
        drop(raw_lease);
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "RemoteCatalogLease::drop blocked Tokio reactor thread"
        );
        tx.send(()).unwrap();
    });
    assert!(wait_until(Duration::from_secs(2), || {
        catalog.active_leases.load(Ordering::SeqCst) == 0
    }));

    // Also test SharedDatasetLease dropped on single-threaded Tokio reactor when retired.
    let (tx2, rx2) = mpsc::channel();
    *catalog.release_blocker.lock().unwrap() = Some(rx2);
    let shared_lease = client.enter_shared(DatasetId(10))?;
    // Retire the slot externally via manager while lease is still active.
    client.shared.leases.invalidate_and_release(DatasetId(10));
    rt.block_on(async {
        let started = Instant::now();
        drop(shared_lease);
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "SharedDatasetLease::drop blocked Tokio reactor thread"
        );
        tx2.send(()).unwrap();
    });
    assert!(wait_until(Duration::from_secs(2), || {
        catalog.active_leases.load(Ordering::SeqCst) == 0
    }));
    Ok(())
}
