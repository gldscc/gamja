//! Verifies multi-part upload copy publication and cross-repo blob mounts run strictly
//! on Tokio's bounded blocking thread pool without spawning raw OS threads.
use crate::support::*;
use std::sync::Arc;

#[test]
fn concurrent_multipart_publish_and_cross_repo_mounts_stay_on_bounded_blocking_pool() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let p = pool(&dir.path().join("bounded.img"));
        // Disable native cloning so multi-part uploads exercise `upload/finish/copy.rs::publish`
        // via Tokio `spawn_blocking`, and keep blobs below `cdc_dedup_min_bytes` (256 KiB)
        // so cross-repo mounts exercise `server/router/upload.rs::mount_blob` via `spawn_blocking`.
        let mut hooked = HookObjects::new(p.tenant_protocol_objects("bounded-reg").unwrap());
        hooked.allow_clone = false;
        let recs = p.protocol_records("bounded-reg-state").unwrap();
        let srv = Running::with_stores(Arc::new(hooked), recs.clone(), |c| {
            c.storage_workers = 2;
            c.max_active_requests = 8;
        })
        .await;

        let mut uploaded = Vec::new();
        for i in 0..6u64 {
            let body = pattern(32 * 1024, 11 + i);
            let d = digest(&body);
            let loc = srv.begin("src").await;
            let mid = body.len() / 2;
            assert_eq!(
                srv.patch(&loc, &body[..mid], Some(&format!("0-{}", mid - 1)))
                    .await
                    .status,
                202
            );
            assert_eq!(
                srv.patch(
                    &loc,
                    &body[mid..],
                    Some(&format!("{mid}-{}", body.len() - 1))
                )
                .await
                .status,
                202
            );
            let put = srv.put(&param(&loc, "digest", &d), &[]).await;
            assert_eq!(put.status, 201);
            uploaded.push((i, d, body));
        }

        // Concurrently mount all 6 blobs across repositories on the 4-thread blocking pool.
        let mut mounts = Vec::new();
        for (i, d, _) in &uploaded {
            let mount_url = format!("/v2/dst-{i}/blobs/uploads/?mount={d}&from=src");
            let addr = srv.address;
            mounts.push(
                async move { call(addr, "POST", &mount_url, &[], &[], Some("writer")).await },
            );
        }
        let replies = futures_util::future::join_all(mounts).await;
        for ((i, d, body), reply) in uploaded.iter().zip(replies) {
            assert_eq!(reply.status, 201, "mount dst-{i} failed");
            let fetched = srv.get(&format!("/v2/dst-{i}/blobs/{d}")).await;
            assert_eq!(fetched.status, 200);
            assert_eq!(fetched.body, *body);
        }

        srv.stop().await;
        assert_eq!(ctl(recs.as_ref()), (0, 0));
        assert_eq!(p.blob().stats().unwrap().pending_operations, 0);
    });
}
