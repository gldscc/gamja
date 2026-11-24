use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

fn checksum(b: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(b))
}

fn target(owner: &str, key: &str) -> Target {
    Target {
        namespace: "web:bucket:data:1".into(),
        dataset: 1,
        key: key.into(),
        owner: owner.into(),
        lease: None,
    }
}

fn config(p: &pool::Pool, work: &std::path::Path) -> Config {
    let mut c = Config::new(work.into());
    c.max_object_bytes = 20 << 20;
    c.max_spool_bytes = 50 << 20;
    c.persistent_state = Some(crate::PersistentState {
        records: p.protocol_records("web-multipart").unwrap(),
        parts: p.tenant_protocol_objects("web-multipart-parts").unwrap(),
    });
    c
}

fn source(name: &str, size: u64) -> Source {
    Source {
        name: name.into(),
        size,
        modified: 1,
        fingerprint: "ab".repeat(32),
        content_type: "application/octet-stream".into(),
    }
}

#[tokio::test]
async fn acknowledged_parts_survive_owner_reopen_and_full_checksum_prevents_mixed_publication() {
    // Ordered upload key encoding preserves prefixes, embedded NULs, and UTF-8 order.
    let keys = ["a", "a\0", "a\0x", "a\u{1}", "a-", "a/", "감"];
    let mut original = keys.to_vec();
    original.sort();
    let mut encoded = keys
        .into_iter()
        .map(|key| (super::super::ordered_key(key), key))
        .collect::<Vec<_>>();
    encoded.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        encoded.into_iter().map(|(_, key)| key).collect::<Vec<_>>(),
        original
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let work = dir.path().join("spool");
    let data = vec![42; 9 << 20];
    let p = pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.user_objects(), config(&p, &work)).unwrap();
    let web = g.uploads();
    let session = web
        .begin(
            target("issuer:one", "large.bin"),
            source("large.bin", data.len() as u64),
            None,
        )
        .await
        .unwrap();
    assert_eq!(session.part_bytes, 8 << 20);
    assert!(
        web.status(target("issuer:other", "large.bin"), &session.id, 0)
            .await
            .is_err()
    );
    let body = &data[..8 << 20];
    assert!(
        web.part(
            target("issuer:one", "large.bin"),
            &session.id,
            1,
            body.len() as u64,
            checksum(b"wrong"),
            StreamingBlob::from_bytes(bytes::Bytes::copy_from_slice(body))
        )
        .await
        .is_err()
    );
    assert!(
        web.status(target("issuer:one", "large.bin"), &session.id, 0)
            .await
            .unwrap()
            .parts
            .is_empty()
    );
    web.part(
        target("issuer:one", "large.bin"),
        &session.id,
        1,
        body.len() as u64,
        checksum(body),
        StreamingBlob::from_bytes(bytes::Bytes::copy_from_slice(body)),
    )
    .await
    .unwrap();
    drop(web);
    drop(g);
    drop(p);
    let p = pool::Pool::open(&[path], volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.user_objects(), config(&p, &work)).unwrap();
    let web = g.uploads();
    let saved = web
        .status(target("issuer:one", "large.bin"), &session.id, 0)
        .await
        .unwrap();
    assert_eq!(saved.parts.len(), 1);
    assert_eq!(saved.parts[0].sha256, checksum(body));
    assert_eq!(
        web.sessions(target("issuer:one", "large.bin"), None)
            .await
            .unwrap()
            .sessions
            .len(),
        1
    );
    let tail = &data[8 << 20..];
    web.part(
        target("issuer:one", "large.bin"),
        &session.id,
        2,
        tail.len() as u64,
        checksum(tail),
        StreamingBlob::from_bytes(bytes::Bytes::copy_from_slice(tail)),
    )
    .await
    .unwrap();
    assert!(
        web.finish(
            target("issuer:one", "large.bin"),
            &session.id,
            checksum(b"mixed source")
        )
        .await
        .is_err()
    );
    assert!(
        p.user_objects()
            .head_object(model::DatasetId(1), "large.bin")
            .is_err()
    );
    web.finish(
        target("issuer:one", "large.bin"),
        &session.id,
        checksum(&data),
    )
    .await
    .unwrap();
    let objects = p.user_objects();
    let o = objects
        .head_object(model::DatasetId(1), "large.bin")
        .unwrap();
    assert_eq!(o.size, data.len() as u64);
    let mut actual = Vec::new();
    objects.get_range(&o, 0, o.size, &mut actual).unwrap();
    assert_eq!(actual, data);
    assert!(
        web.sessions(target("issuer:one", "large.bin"), None)
            .await
            .unwrap()
            .sessions
            .is_empty()
    );
    web.finish(
        target("issuer:one", "large.bin"),
        &session.id,
        checksum(&data),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn condition_frozen_abort_activity_migration_and_durable_finalization_queue() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let work = dir.path().join("spool");
    let p = pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap();

    // 1. Frozen condition at begin, pre-index dataset activity migration, and safe abort.
    let g = Gateway::native_uploads(p.user_objects(), config(&p, &work)).unwrap();
    let web = g.uploads();
    let data = b"new bytes";
    let s = web
        .begin(
            target("owner", "large.bin"),
            source("large.bin", data.len() as u64),
            None,
        )
        .await
        .unwrap();
    web.part(
        target("owner", "large.bin"),
        &s.id,
        1,
        data.len() as u64,
        checksum(data),
        StreamingBlob::from_bytes(bytes::Bytes::from_static(data)),
    )
    .await
    .unwrap();
    let persistent = g.state.config.persistent_state.clone().unwrap();
    let activity = super::activity(persistent.clone()).unwrap();
    assert!(activity.has_pending(model::DatasetId(1)).unwrap());
    // Simulate the pre-index control schema and a crash during its idempotent rebuild.
    persistent
        .records
        .remove(&format!("{}{}", dataset_prefix(1), s.id))
        .unwrap();
    let mut control: serde_json::Value =
        serde_json::from_slice(&persistent.records.load("control").unwrap().unwrap()).unwrap();
    control.as_object_mut().unwrap().remove("dataset_indexed");
    persistent
        .records
        .save("control", &serde_json::to_vec(&control).unwrap())
        .unwrap();
    drop(activity);
    drop(web);
    drop(g);
    let activity = super::activity(persistent).unwrap();
    assert!(activity.has_pending(model::DatasetId(1)).unwrap());
    assert!(!activity.has_pending(model::DatasetId(2)).unwrap());

    let mut c = config(&p, &work);
    c.multipart_ttl = std::time::Duration::from_secs(1);
    let g = Gateway::native_uploads(p.user_objects(), c).unwrap();
    let web = g.uploads();
    let o = p.user_objects();
    let prior = o
        .put_object(
            model::DatasetId(1),
            "large.bin",
            &mut &b"concurrent"[..],
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(
        web.finish(target("owner", "large.bin"), &s.id, checksum(data))
            .await
            .is_err()
    );
    assert_eq!(
        o.head_object(model::DatasetId(1), "large.bin")
            .unwrap()
            .version,
        prior.version
    );
    drop(o);
    web.abort(target("owner", "large.bin"), &s.id)
        .await
        .unwrap();
    assert!(!activity.has_pending(model::DatasetId(1)).unwrap());
    drop(activity);

    // 2. Async queued completion keeps foreground status responsive.
    let queued = vec![9; 1024 * 1024];
    let q = web
        .begin(
            target("owner", "queued.bin"),
            source("queued.bin", queued.len() as u64),
            None,
        )
        .await
        .unwrap();
    web.part(
        target("owner", "queued.bin"),
        &q.id,
        1,
        queued.len() as u64,
        checksum(&queued),
        StreamingBlob::from_bytes(queued.clone().into()),
    )
    .await
    .unwrap();
    web.complete(target("owner", "queued.bin"), &q.id, checksum(&queued))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let page = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            web.status(target("owner", "queued.bin"), &q.id, 0),
        )
        .await
        .expect("foreground status must not wait for publication")
        .unwrap();
        if page.session.status == "done" {
            break;
        }
        assert_eq!(page.session.status, "completing");
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // 3. Durable finalization queue survives cleanup & pool reopen and joins on shutdown.
    let durable = b"queued publication";
    let d = web
        .begin(
            target("owner", "durable.bin"),
            source("durable.bin", durable.len() as u64),
            None,
        )
        .await
        .unwrap();
    web.part(
        target("owner", "durable.bin"),
        &d.id,
        1,
        durable.len() as u64,
        checksum(durable),
        StreamingBlob::from_bytes(bytes::Bytes::from_static(durable)),
    )
    .await
    .unwrap();
    // Crash window: acceptance committed, before the runtime task was launched.
    {
        let mut u =
            load_upload(&g.state, &d.id, "web:bucket:data:1", "durable.bin", "owner").unwrap();
        u.value.web.as_mut().unwrap().completion = Some(checksum(durable));
        u.value.session.touched = 1;
        save_upload(
            &g.state,
            &mut u,
            &[missing(format!("w/{}", d.id), d.id.as_bytes().to_vec())],
        )
        .unwrap();
    }
    web.cleanup().await.unwrap();
    assert_eq!(
        web.status(target("owner", "durable.bin"), &d.id, 0)
            .await
            .unwrap()
            .session
            .status,
        "completing"
    );
    g.quiesce(std::time::Duration::from_secs(5)).await.unwrap();
    drop(web);
    drop(g);
    drop(p);

    let p = pool::Pool::open(&[path], volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.user_objects(), config(&p, &work)).unwrap();
    let web = g.uploads();
    web.kick().await.unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let status = web
            .status(target("owner", "durable.bin"), &d.id, 0)
            .await
            .unwrap();
        if status.session.status == "done" {
            break;
        }
        assert_ne!(status.session.status, "failed");
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let object = p
        .user_objects()
        .head_object(model::DatasetId(1), "durable.bin")
        .unwrap();
    assert_eq!(object.size, durable.len() as u64);
    g.quiesce(std::time::Duration::from_secs(5)).await.unwrap();
    drop(g);
    assert!(
        web.status(target("owner", "durable.bin"), &d.id, 0)
            .await
            .is_err()
    );
}
