//! Verifies zero-copy clone/compose reads zero payload bytes on verified parts,
//! producer error/panic safety on version-mismatch fallback, and digest rejection.
use crate::support::*;
use contracts::StateStore;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

async fn counted_server(p: &pool::Pool, bytes: Arc<AtomicU64>, fault: Arc<AtomicU64>) -> Running {
    let mut h = HookObjects::new(p.tenant_protocol_objects("counted-registry").unwrap());
    h.on_read_before = Some(Box::new(move |o, n| {
        if o.key.starts_with("upload-data/") {
            bytes.fetch_add(n, Ordering::Relaxed);
        }
        Ok(())
    }));
    h.on_read_after = Some(Box::new(move |o, _| {
        if o.key.starts_with("upload-data/") {
            match fault.swap(0, Ordering::AcqRel) {
                1 => return Err(std::io::Error::other("read failed after complete bytes").into()),
                2 => panic!("injected producer panic after complete bytes"),
                _ => {}
            }
        }
        Ok(())
    }));
    let r = p.protocol_records("counted-registry-state").unwrap();
    Running::with_stores(Arc::new(h), r, |_| {}).await
}

fn tamper_part_version(recs: &dyn StateStore, loc: &str, part_idx: u32) {
    let upload_id = path(loc).rsplit('/').next().unwrap().to_owned();
    let pkey = format!("part/{upload_id}/{part_idx:08}");
    let raw = recs.load(&pkey).unwrap().unwrap();
    let mut part: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    part["object_version"] = serde_json::json!("0".repeat(64));
    recs.apply(&[contracts::StateMutation {
        key: pkey,
        condition: contracts::StateCondition::Any,
        value: Some(serde_json::to_vec(&part).unwrap()),
    }])
    .unwrap();
}

#[tokio::test]
async fn finalization_single_pass_producer_faults_and_digest_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("parts.img");
    let p = pool(&img);
    let (bytes, fault) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let srv = counted_server(&p, bytes.clone(), fault.clone()).await;
    let recs = p.protocol_records("counted-registry-state").unwrap();

    // 1. Producer error or panic on fallback verification read is never clean EOF or visible blob.
    for mode in [1u64, 2] {
        let loc = srv.begin("producer").await;
        let payload = vec![mode as u8; 65536];
        assert_eq!(srv.patch(&loc, &payload, None).await.status, 202);
        tamper_part_version(recs.as_ref(), &loc, 0);
        fault.store(mode, Ordering::Release);
        let d = digest(&payload);
        assert_eq!(srv.put(&param(&loc, "digest", &d), &[]).await.status, 500);
        assert_eq!(
            srv.head(&format!("/v2/producer/blobs/{d}")).await.status,
            404
        );
        assert_eq!(p.blob().stats().unwrap().pending_operations, 0);
    }

    // 2. Zero-copy clone/compose across pool reopen reads 0 payload bytes.
    let mut sessions = Vec::new();
    for (size, parts) in [(0, 0), (65536, 1), (65537, 1), (192 * 1024, 3)] {
        let loc = srv.begin("reads").await;
        let payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let mut off = 0;
        for i in 0..parts {
            let end = if i + 1 == parts {
                size
            } else {
                off + size / parts
            };
            let rng = format!("{off}-{}", end - 1);
            assert_eq!(
                srv.patch(&loc, &payload[off..end], Some(&rng)).await.status,
                202
            );
            off = end;
        }
        sessions.push((loc, payload));
    }
    srv.stop().await;
    drop(recs);
    drop(p);

    let p = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    let srv = counted_server(&p, bytes.clone(), fault).await;
    for (loc, payload) in sessions {
        bytes.store(0, Ordering::Relaxed);
        assert_eq!(
            srv.put(&param(&loc, "digest", &digest(&payload)), &[])
                .await
                .status,
            201
        );
        assert_eq!(bytes.load(Ordering::Relaxed), 0);
        assert_eq!(
            srv.get(&format!("/v2/reads/blobs/{}", digest(&payload)))
                .await
                .body,
            payload
        );
    }

    // 3. Bad digest leaves zero pending ops and never overwrites existing blob.
    let orig = b"previously committed blob";
    let existing = srv.blob("existing", orig).await;
    let wrong = digest(b"not the uploaded payload");
    for size in [0, 65537] {
        for (repo, td, byte) in [("bad-digest", &wrong, 3u8), ("existing", &existing, 8)] {
            let loc = srv.begin(repo).await;
            if size > 0 {
                assert_eq!(srv.patch(&loc, &vec![byte; size], None).await.status, 202);
            }
            let fail = srv.put(&param(&loc, "digest", td), &[]).await;
            assert!(fail.status == 400 && fail.error_code() == "DIGEST_INVALID");
            assert_eq!(p.blob().stats().unwrap().pending_operations, 0);
        }
        assert_eq!(
            srv.head(&format!("/v2/bad-digest/blobs/{wrong}"))
                .await
                .status,
            404
        );
        assert_eq!(
            srv.get(&format!("/v2/existing/blobs/{existing}"))
                .await
                .body,
            orig
        );
    }
    srv.stop().await;
}
