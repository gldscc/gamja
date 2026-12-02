use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

fn ck(b: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(b))
}
fn tgt(owner: &str, key: &str) -> Target {
    let ns = "web:bucket:data:1".into();
    Target {
        namespace: ns,
        dataset: 1,
        key: key.into(),
        owner: owner.into(),
        lease: None,
    }
}
fn cfg(p: &pool::Pool, work: &std::path::Path) -> Config {
    let mut c = Config::new(
        work.into(),
        crate::PersistentState {
            records: p.protocol_records("web-multipart").unwrap(),
            parts: p.tenant_protocol_objects("web-multipart-parts").unwrap(),
        },
    );
    (c.limits.max_object_bytes, c.limits.max_spool_bytes) = (20 << 20, 50 << 20);
    c
}
fn src(name: &str, size: u64) -> Source {
    let fp = "ab".repeat(32);
    let ct = "application/octet-stream".into();
    Source {
        name: name.into(),
        size,
        modified: 1,
        fingerprint: fp,
        content_type: ct,
    }
}
async fn put_part(
    w: &Uploads,
    o: &str,
    k: &str,
    id: &str,
    n: i32,
    b: &[u8],
    sha: String,
) -> S3Result<contracts::uploads::Part> {
    let blob = StreamingBlob::from_bytes(bytes::Bytes::copy_from_slice(b));
    w.part(tgt(o, k), id, n, b.len() as u64, sha, blob).await
}

#[tokio::test]
async fn web_multipart_reopen_checksum_activity_migration_and_durable_queue() {
    let keys = ["a", "a\0", "a\0x", "a\u{1}", "a-", "a/", "감"];
    let mut orig = keys.to_vec();
    orig.sort();
    let mut enc: Vec<_> = keys
        .into_iter()
        .map(|k| (super::super::ordered_key(k), k))
        .collect();
    enc.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(enc.into_iter().map(|(_, k)| k).collect::<Vec<_>>(), orig);

    let dir = tempfile::tempdir().unwrap();
    let (path, work, data) = (
        dir.path().join("pool"),
        dir.path().join("spool"),
        vec![42u8; 9 << 20],
    );
    let full_ck = ck(&data);
    let p = pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.user_objects(), cfg(&p, &work)).unwrap();
    let web = g.uploads();
    let s = web
        .begin(
            tgt("issuer:one", "large.bin"),
            src("large.bin", data.len() as u64),
            None,
        )
        .await
        .unwrap();
    assert_eq!(s.part_bytes, 8 << 20);
    assert!(
        web.status(tgt("issuer:other", "large.bin"), &s.id, 0)
            .await
            .is_err()
    );

    let head = &data[..8 << 20];
    assert!(
        put_part(
            &web,
            "issuer:one",
            "large.bin",
            &s.id,
            1,
            head,
            ck(b"wrong")
        )
        .await
        .is_err()
    );
    assert!(
        web.status(tgt("issuer:one", "large.bin"), &s.id, 0)
            .await
            .unwrap()
            .parts
            .is_empty()
    );
    put_part(&web, "issuer:one", "large.bin", &s.id, 1, head, ck(head))
        .await
        .unwrap();
    drop((web, g, p));

    let p = pool::Pool::open(std::slice::from_ref(&path), volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.user_objects(), cfg(&p, &work)).unwrap();
    let web = g.uploads();
    let saved = web
        .status(tgt("issuer:one", "large.bin"), &s.id, 0)
        .await
        .unwrap();
    assert_eq!(
        (saved.parts.len(), saved.parts[0].sha256.as_str()),
        (1, ck(head).as_str())
    );

    let tail = &data[8 << 20..];
    put_part(&web, "issuer:one", "large.bin", &s.id, 2, tail, ck(tail))
        .await
        .unwrap();
    assert!(
        web.finish(tgt("issuer:one", "large.bin"), &s.id, ck(b"mixed"))
            .await
            .is_err()
    );
    assert!(
        p.user_objects()
            .head_object(model::DatasetId(1), "large.bin")
            .is_err()
    );
    web.finish(tgt("issuer:one", "large.bin"), &s.id, full_ck.clone())
        .await
        .unwrap();
    {
        let objs = p.user_objects();
        let o = objs.head_object(model::DatasetId(1), "large.bin").unwrap();
        let mut actual = Vec::new();
        objs.get_range(&o, 0, o.size, &mut actual).unwrap();
        assert_eq!((o.size, actual), (data.len() as u64, data));
    }
    web.finish(tgt("issuer:one", "large.bin"), &s.id, full_ck)
        .await
        .unwrap();

    // Frozen Missing condition conflict, pre-index dataset activity migration, and abort.
    let small = b"new bytes";
    let s2 = web
        .begin(
            tgt("owner", "cond.bin"),
            src("cond.bin", small.len() as u64),
            None,
        )
        .await
        .unwrap();
    put_part(&web, "owner", "cond.bin", &s2.id, 1, small, ck(small))
        .await
        .unwrap();
    let pers = g.state.config.multipart.persistent_state.clone();
    assert!(
        super::activity(pers.clone())
            .unwrap()
            .has_pending(model::DatasetId(1))
            .unwrap()
    );
    pers.records
        .remove(&format!("{}{}", dataset_prefix(1), s2.id))
        .unwrap();
    let mut ctl: serde_json::Value =
        serde_json::from_slice(&pers.records.load("control").unwrap().unwrap()).unwrap();
    ctl.as_object_mut().unwrap().remove("dataset_indexed");
    pers.records
        .save("control", &serde_json::to_vec(&ctl).unwrap())
        .unwrap();
    drop((web, g));
    let act = super::activity(pers).unwrap();
    assert!(
        act.has_pending(model::DatasetId(1)).unwrap()
            && !act.has_pending(model::DatasetId(2)).unwrap()
    );

    let mut c = cfg(&p, &work);
    c.multipart.multipart_ttl = std::time::Duration::from_secs(1);
    let g = Gateway::native_uploads(p.user_objects(), c).unwrap();
    let web = g.uploads();
    let prior = p
        .user_objects()
        .put_object(
            model::DatasetId(1),
            "cond.bin",
            &mut &b"concurrent"[..],
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(
        web.finish(tgt("owner", "cond.bin"), &s2.id, ck(small))
            .await
            .is_err()
    );
    assert_eq!(
        p.user_objects()
            .head_object(model::DatasetId(1), "cond.bin")
            .unwrap()
            .version,
        prior.version
    );
    web.abort(tgt("owner", "cond.bin"), &s2.id).await.unwrap();
    assert!(!act.has_pending(model::DatasetId(1)).unwrap());

    // Durable finalization queue survives cleanup & pool reopen and joins on shutdown.
    let dur = b"queued publication";
    let d = web
        .begin(
            tgt("owner", "durable.bin"),
            src("durable.bin", dur.len() as u64),
            None,
        )
        .await
        .unwrap();
    put_part(&web, "owner", "durable.bin", &d.id, 1, dur, ck(dur))
        .await
        .unwrap();
    let mut u = load_upload(&g.state, &d.id, "web:bucket:data:1", "durable.bin", "owner").unwrap();
    u.value.web.as_mut().unwrap().completion = Some(ck(dur));
    u.value.session.touched = 1;
    save_upload(
        &g.state,
        &mut u,
        &[missing(format!("w/{}", d.id), d.id.as_bytes().to_vec())],
    )
    .unwrap();
    web.cleanup().await.unwrap();
    assert_eq!(
        web.status(tgt("owner", "durable.bin"), &d.id, 0)
            .await
            .unwrap()
            .session
            .status,
        "completing"
    );
    g.quiesce(std::time::Duration::from_secs(5)).await.unwrap();
    drop((act, web, g, p));

    let p = pool::Pool::open(&[path], volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.user_objects(), cfg(&p, &work)).unwrap();
    let web = g.uploads();
    web.kick().await.unwrap();
    let dl = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let st = web
            .status(tgt("owner", "durable.bin"), &d.id, 0)
            .await
            .unwrap()
            .session
            .status;
        if st == "done" {
            break;
        }
        assert!(st == "completing" && tokio::time::Instant::now() < dl);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        p.user_objects()
            .head_object(model::DatasetId(1), "durable.bin")
            .unwrap()
            .size,
        dur.len() as u64
    );
    g.quiesce(std::time::Duration::from_secs(5)).await.unwrap();
    drop(g);
    assert!(
        web.status(tgt("owner", "durable.bin"), &d.id, 0)
            .await
            .is_err()
    );
}
