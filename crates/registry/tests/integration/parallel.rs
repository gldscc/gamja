//! Native concurrency regression/diagnostic; client buffers are not server RSS measurements.
use crate::support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "heavy: parallel 8 MiB uploads stress test (run via mise run test:heavy)"]
async fn parallel_eight_mib_uploads_fit_default_native_budget() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool::Pool::create_image(
        dir.path().join("pool.img"),
        1 << 30,
        volume::Limits::default(),
    )
    .unwrap();
    let recs = p.protocol_records("registry-state").unwrap();
    let objs = p.tenant_protocol_objects("registry-parallel").unwrap();
    let srv = Running::with_stores(objs, recs.clone(), &dir.path().join("spool"), |_| {}).await;

    let mut statuses = Vec::new();
    for round in 0..4u64 {
        let (b1, b2) = (
            pattern(8 << 20, 17 + round * 2),
            pattern(8 << 20, 18 + round * 2),
        );
        let (l1, l2) = (
            srv.begin("parallel/repo").await,
            srv.begin("parallel/repo").await,
        );
        let (p1, p2) = (
            param(&l1, "digest", &digest(&b1)),
            param(&l2, "digest", &digest(&b2)),
        );
        let (r1, r2) = tokio::join!(srv.put(&p1, &b1), srv.put(&p2, &b2));
        statuses.push((r1.status, r2.status));
    }
    srv.stop().await;
    assert!(
        statuses.iter().all(|(a, b)| *a == 201 && *b == 201),
        "{statuses:?}"
    );
    assert_eq!(ctl(recs.as_ref()), (0, 0));
}
