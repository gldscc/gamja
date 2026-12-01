use crate::support::*;
use contracts::unified_view::{
    CreateProjectionReq, ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort,
    ProjectionRbacScope, ProjectionSource,
};
use registry::OciProjectionOptions;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

async fn upload_chunked(srv: &Running, repo: &str, payload: &[u8], part_size: usize) -> String {
    let (mut loc, mut off) = (srv.begin(repo).await, 0);
    while off < payload.len() {
        let end = (off + part_size).min(payload.len());
        let r = srv
            .patch(
                &loc,
                &payload[off..end],
                Some(&format!("{off}-{}", end - 1)),
            )
            .await;
        assert_eq!(r.status, 202);
        loc = r.location();
        off = end;
    }
    let d = digest(payload);
    assert_eq!(srv.put(&param(&loc, "digest", &d), &[]).await.status, 201);
    d
}

#[tokio::test]
async fn fastcdc_dedup_range_lazy_pull_and_zero_copy_oci_projection() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("cdc-pool.img");
    let p = pool::Pool::create_image(img, 128 << 20, volume::Limits::default()).unwrap();
    let (puts, put_b, reads, read_b) = (
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let mut spy = HookObjects::new(p.tenant_protocol_objects("cdc-registry").unwrap());
    let (p1, pb1) = (puts.clone(), put_b.clone());
    spy.on_put = Some(Box::new(move |k, n| {
        if k.starts_with("cdc/chunks/") {
            p1.fetch_add(1, Ordering::Relaxed);
            pb1.fetch_add(n, Ordering::Relaxed);
        }
    }));
    let (r1, rb1) = (reads.clone(), read_b.clone());
    spy.on_read_before = Some(Box::new(move |o, n| {
        if o.key.starts_with("cdc/chunks/") {
            r1.fetch_add(1, Ordering::Relaxed);
            rb1.fetch_add(n, Ordering::Relaxed);
        }
        Ok(())
    }));
    let reset = || {
        for a in [&puts, &put_b, &reads, &read_b] {
            a.store(0, Ordering::Relaxed);
        }
    };
    let recs = p.protocol_records("cdc-registry-state").unwrap();
    let srv = Running::with_stores(Arc::new(spy), recs, &dir.path().join("spool"), |c| {
        c.cdc_dedup_min_bytes = 64 * 1024;
    })
    .await;

    // 1. FastCDC dedup across modified prefix and cross-repo identical upload.
    let v1 = pattern(512 * 1024, 4242);
    let mut v2 = pattern(4096, 9999);
    v2.extend_from_slice(&v1);

    reset();
    let d1 = upload_chunked(&srv, "models/qwen", &v1, 192 * 1024).await;
    assert_eq!(put_b.load(Ordering::Relaxed), v1.len() as u64);

    reset();
    let d2 = upload_chunked(&srv, "models/qwen", &v2, 256 * 1024).await;
    assert!(put_b.load(Ordering::Relaxed) < (v2.len() as u64) / 2);

    reset();
    assert_eq!(
        upload_chunked(&srv, "models/qwen-fork", &v1, 512 * 1024).await,
        d1
    );
    assert_eq!(
        (puts.load(Ordering::Relaxed), put_b.load(Ordering::Relaxed)),
        (0, 0)
    );

    // 2. HTTP Range lazy-pull on GET and HEAD (206 & 416).
    let url = format!("/v2/models/qwen/blobs/{d1}");
    let len = v1.len();
    for (hdr, cr, s, e) in [
        ("bytes=0-127", format!("bytes 0-127/{len}"), 0, 128),
        (
            "bytes=200000-204095",
            format!("bytes 200000-204095/{len}"),
            200_000,
            204_096,
        ),
        (
            "bytes=-256",
            format!("bytes {}-{}/{len}", len - 256, len - 1),
            len - 256,
            len,
        ),
    ] {
        reset();
        let r = srv
            .req("GET", &url, &[], &[("range", hdr)], Some("reader"))
            .await;
        assert_eq!(
            (r.status, r.hdr("accept-ranges"), r.hdr("content-range")),
            (206, "bytes", cr.as_str())
        );
        assert_eq!(r.body, &v1[s..e]);
        assert!(read_b.load(Ordering::Relaxed) < (len as u64) / 2);

        reset();
        let h = srv
            .req("HEAD", &url, &[], &[("range", hdr)], Some("reader"))
            .await;
        assert_eq!(
            (h.status, h.hdr("accept-ranges"), h.hdr("content-range")),
            (206, "bytes", cr.as_str())
        );
        assert_eq!(
            (
                h.hdr("content-length"),
                h.body.is_empty(),
                reads.load(Ordering::Relaxed)
            ),
            ((e - s).to_string().as_str(), true, 0)
        );
    }
    for bad in [
        "bytes=9999999-",
        "bytes=500-100",
        "bytes=invalid",
        "bytes=0-1,2-3",
    ] {
        for m in ["GET", "HEAD"] {
            let err = srv
                .req(m, &url, &[], &[("range", bad)], Some("reader"))
                .await;
            assert_eq!(
                (err.status, err.hdr("content-range")),
                (416, format!("bytes */{len}").as_str())
            );
        }
    }

    // 3. Publish OCI manifest and project zero-copy into ProjectionPort.
    let cfg = srv.blob("models/qwen", b"{}").await;
    let m = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg, "size": 2},
        "layers": [{"mediaType": "application/octet-stream", "digest": d2, "size": v2.len(),
                    "annotations": {"org.opencontainers.image.title": "weights/model.safetensors"}}]
    }))
    .unwrap();
    assert_eq!(srv.put_manifest("models/qwen", "v2", &m).await.status, 201);

    let pid = ProjectionId::parse("qwen-v2-oci").unwrap();
    let opts = OciProjectionOptions {
        projection_id: pid.clone(),
        export_path: "/proj/qwen-v2-oci".into(),
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: vec!["bob".into()],
            allow_read_roles: vec![],
            allow_write_roles: vec![],
            read_only_for_non_owners: true,
        },
        include_config: false,
    };
    let spec = srv
        .gateway
        .extract_projection("models/qwen".into(), "v2".into(), opts)
        .await
        .unwrap();
    assert!(
        matches!(&spec.source, ProjectionSource::OciRepositoryTag { repository, reference } if repository == "models/qwen" && reference == "v2")
    );
    assert_eq!(
        (spec.entries.len(), spec.entries[0].logical_path.as_str()),
        (1, "weights/model.safetensors")
    );
    assert!(spec.entries[0].chunks.len() > 1);

    let ps = p.projection_store();
    let pref = ps
        .create_projection(&CreateProjectionReq::new(spec))
        .unwrap();
    assert_eq!((pref.copied_bytes, pref.total_bytes), (0, v2.len() as u64));
    let wdir = ps.lookup(&pid, 1, "weights", "alice", &[]).unwrap();
    let node = ps
        .lookup(&pid, wdir.inode, "model.safetensors", "alice", &[])
        .unwrap();
    let mut got = Vec::new();
    ps.read_range(
        &pid,
        node.inode,
        150_000,
        16_384,
        ProjectionActor::new("bob", &[]),
        &mut got,
    )
    .unwrap();
    assert_eq!(got, v2[150_000..166_384]);

    // 4. Delete v1 from models/qwen -> shared chunks survive for qwen-fork.
    assert_eq!(srv.del(&url).await.status, 202);
    let fork = srv.get(&format!("/v2/models/qwen-fork/blobs/{d1}")).await;
    assert_eq!((fork.status, fork.body), (200, v1));
    srv.stop().await;
}
