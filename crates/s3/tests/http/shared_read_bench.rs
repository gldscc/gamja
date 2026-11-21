use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual shared S3 loopback benchmark"]
async fn shared_files_http_abba() {
    use filesystem::{BLOCK_BYTES, model::SetAttributes};
    let directory = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        directory.path().join("read.img"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let dataset = DatasetId(1);
    let files = pool.filesystem(dataset, true).unwrap();
    let shared = Arc::new(objects::FileObjects::new(files.clone()).unwrap());
    let mut seed = 91u64;
    let mut expected: Vec<u8> = (0..15 * BLOCK_BYTES)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect();
    let initial = shared
        .put_object(
            dataset,
            "nested/mixed",
            &mut expected.as_slice(),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let ObjectReference::File(reference) = initial.reference else {
        panic!("expected file")
    };
    let overlay = [23; BLOCK_BYTES];
    files
        .write(reference.inode, 4 * BLOCK_BYTES as u64, &overlay)
        .unwrap();
    expected[4 * BLOCK_BYTES..5 * BLOCK_BYTES].copy_from_slice(&overlay);
    expected.resize(17 * BLOCK_BYTES, 0);
    files
        .setattr(
            reference.inode,
            &SetAttributes {
                size: Some(expected.len() as u64),
                ..Default::default()
            },
        )
        .unwrap();
    let expected: Arc<[u8]> = Arc::from(&expected[1..=16 * BLOCK_BYTES]);
    let api = Running::start(shared, &directory.path().join("gateway")).await;
    let store = pool.raw_store();
    for clients in [1, 4] {
        let start = Arc::new(tokio::sync::Barrier::new(clients + 1));
        let warm = Arc::new(tokio::sync::Barrier::new(clients + 1));
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..clients {
            let (expected, start, warm, address) =
                (expected.clone(), start.clone(), warm.clone(), api.address);
            workers.spawn(async move {
                let fetch = || {
                    request(
                        address,
                        "GET",
                        "/test-bucket/nested/mixed",
                        vec![],
                        &[("range", "bytes=1-1048576")],
                        Some(SECRET),
                    )
                };
                for _ in 0..16 {
                    let reply = fetch().await;
                    assert_eq!(reply.status, 206);
                    assert_eq!(reply.body, expected.as_ref());
                }
                warm.wait().await;
                start.wait().await;
                let mut samples = Vec::with_capacity(128);
                for _ in 0..128 {
                    let began = std::time::Instant::now();
                    let reply = fetch().await;
                    samples.push(began.elapsed().as_nanos());
                    assert_eq!(reply.status, 206);
                    assert_eq!(reply.body, expected.as_ref());
                }
                samples
            });
        }
        warm.wait().await;
        let before = store.telemetry();
        let began = std::time::Instant::now();
        start.wait().await;
        let mut samples = Vec::with_capacity(clients * 128);
        while let Some(result) = workers.join_next().await {
            samples.extend(result.unwrap());
        }
        let throughput = samples.len() as f64 / began.elapsed().as_secs_f64();
        let after = store.telemetry();
        assert_eq!(after.errors, before.errors);
        samples.sort_unstable();
        let p50 = samples[(samples.len() / 2) - 1] as f64 / 1e6;
        let p99 = samples[(samples.len() * 99).div_ceil(100) - 1] as f64 / 1e6;
        println!(
            "shared_s3_stat clients={clients} samples={} rate={throughput:.2} p50_ms={p50:.3} p99_ms={p99:.3} reads={} read_bytes={}",
            samples.len(),
            (after.reads - before.reads) / samples.len() as u64,
            (after.read_bytes - before.read_bytes) / samples.len() as u64
        );
    }
    api.stop().await;
    pool.drain(Duration::from_secs(1)).unwrap();
}
