use crate::support::*;
use contracts::{ObjectService, StateStore};
use model::*;
use std::{
    io::{Read, Seek, SeekFrom, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

struct Counters {
    clones: AtomicUsize,
    reads: AtomicU64,
    read_calls: AtomicUsize,
    lost: AtomicBool,
}

async fn start_clone(
    p: &pool::Pool,
    lost: bool,
) -> (
    Running,
    Arc<dyn ObjectService>,
    Arc<dyn StateStore>,
    Arc<Counters>,
) {
    let ctr = Arc::new(Counters {
        clones: AtomicUsize::new(0),
        reads: AtomicU64::new(0),
        read_calls: AtomicUsize::new(0),
        lost: AtomicBool::new(lost),
    });
    let mut h = HookObjects::new(p.tenant_protocol_objects("clone-blobs").unwrap());
    let (c1, c2) = (ctr.clone(), ctr.clone());
    h.on_read_before = Some(Box::new(move |o, n| {
        if o.key.starts_with("upload-data/") {
            c1.read_calls.fetch_add(1, Ordering::Relaxed);
            c1.reads.fetch_add(n, Ordering::Relaxed);
        }
        Ok(())
    }));
    h.on_clone_after = Some(Box::new(move || {
        c2.clones.fetch_add(1, Ordering::Relaxed);
        if c2.lost.swap(false, Ordering::AcqRel) {
            return Err(Error::OutcomeUnknown("injected clone reply loss".into()));
        }
        Ok(())
    }));
    let objs: Arc<dyn ObjectService> = Arc::new(h);
    let recs = p.protocol_records("clone-state").unwrap();
    let srv = Running::with_stores(objs.clone(), recs.clone(), |_| {}).await;
    (srv, objs, recs, ctr)
}

#[tokio::test]
async fn native_clone_rejects_bad_digest_recovers_lost_reply_and_blocks_corrupted_source() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let body = pattern(128 * 1024, 17);
    let lost_target;
    {
        let p = pool(&img);
        let (srv, objs, recs, ctr) = start_clone(&p, true).await;

        // 1. Wrong digest fails immediately via ingress-recorded SHA-256 (0 bytes downloaded),
        // without quota leak on cancel.
        let loc = srv.begin("wrong").await;
        let bad = srv
            .put(&param(&loc, "digest", &digest(b"wrong")), &body)
            .await;
        assert_eq!(bad.status, 400);
        assert_eq!(bad.error_code(), "DIGEST_INVALID");
        assert_eq!(
            (
                ctr.clones.load(Ordering::Relaxed),
                ctr.read_calls.load(Ordering::Relaxed),
                ctr.reads.load(Ordering::Relaxed),
            ),
            (0, 0, 0)
        );
        assert_eq!(srv.del(&path(&loc)).await.status, 204);
        assert_eq!(ctl(recs.as_ref()).1, 0);

        // 2. Lost clone reply is not auto-retried and preserves source + quota across reopen.
        let loc = srv.begin("lost").await;
        lost_target = param(&loc, "digest", &digest(&body));
        assert_eq!(srv.put(&lost_target, &body).await.status, 503);
        assert_eq!(
            (
                ctr.clones.load(Ordering::Relaxed),
                ctr.read_calls.load(Ordering::Relaxed),
                ctl(recs.as_ref()),
            ),
            (1, 0, (1, body.len() as u64))
        );
        assert_eq!(
            objs.list_objects(DATASET, "upload-data/", None, 128)
                .unwrap()
                .objects
                .len(),
            1
        );
        srv.stop().await;
    }

    // 3. Reopen resolves lost clone reply on explicit retry with zero re-downloads and cleans up.
    let p = pool::Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let (srv, objs, recs, ctr) = start_clone(&p, false).await;
    let res = srv.put(&lost_target, &[]).await;
    assert_eq!(
        (
            res.status,
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (201, 1, 0, 0)
    );
    assert_eq!(ctl(recs.as_ref()), (0, 0));
    assert!(recs.list("gc/", None, 128).unwrap().keys.is_empty());
    assert!(
        objs.list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    assert_eq!(srv.get(&path(&res.location())).await.body, body);

    // 4. Legacy part (without ingress provenance) falls back to streaming get_range and catches
    // on-disk corruption before clone publication.
    let corrupt = pattern(128 * 1024, 99);
    let loc = srv.begin("corrupt").await;
    assert_eq!(
        srv.req("PATCH", &path(&loc), &corrupt, &[], Some("writer"))
            .await
            .status,
        202
    );
    let upload_id = path(&loc).rsplit('/').next().unwrap().to_owned();
    let pkey = format!("part/{upload_id}/00000000");
    let raw_part = recs.load(&pkey).unwrap().unwrap();
    let mut legacy_part: serde_json::Value = serde_json::from_slice(&raw_part).unwrap();
    legacy_part.as_object_mut().unwrap().remove("sha256");
    legacy_part
        .as_object_mut()
        .unwrap()
        .remove("object_version");
    recs.apply(&[contracts::StateMutation {
        key: pkey,
        condition: contracts::StateCondition::Any,
        value: Some(serde_json::to_vec(&legacy_part).unwrap()),
    }])
    .unwrap();

    let src = objs
        .list_objects(DATASET, "upload-data/", None, 128)
        .unwrap()
        .objects
        .pop()
        .unwrap();
    let ObjectReference::Blob(rcpt) = src.reference else {
        panic!()
    };
    let (shard_path, off) = {
        let mut cur = p.blob().manifest(&rcpt).unwrap();
        let (_entry, ptr) = cur.next_extent().unwrap().unwrap();
        let ptr = ptr.unwrap();
        let loc = p.blob().slab().slab_location(ptr.slab_id).unwrap();
        let mut slab_dir = img.canonicalize().unwrap().into_os_string();
        slab_dir.push(".slab");
        let shard = std::path::PathBuf::from(slab_dir)
            .join(model::hex::encode(&loc.shards[0].replica_id))
            .join(format!("slab-{:016x}-00.slab", ptr.slab_id.0));
        (shard, 71 + u64::from(ptr.byte_offset))
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&shard_path)
        .unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    let mut byte = [0];
    f.read_exact(&mut byte).unwrap();
    byte[0] ^= 0x40;
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&byte).unwrap();
    f.sync_all().unwrap();

    let before = ctr.clones.load(Ordering::Relaxed);
    let d = digest(&corrupt);
    assert_eq!(srv.put(&param(&loc, "digest", &d), &[]).await.status, 500);
    assert_eq!(ctr.clones.load(Ordering::Relaxed), before);
    assert_eq!(ctr.read_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        srv.head(&format!("/v2/corrupt/blobs/{d}")).await.status,
        404
    );
    srv.stop().await;
}

#[tokio::test]
async fn verified_clone_zero_redownload_and_version_tamper_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("clone_fast.img");
    let p = pool(&img);
    let (srv, objs, _recs, ctr) = start_clone(&p, false).await;

    // 1. Single-part inline upload (<= 128 KiB inline spool threshold) clones with 0 get_range calls.
    let small = pattern(64 * 1024, 31);
    let small_digest = digest(&small);
    let loc = srv.begin("fast-inline").await;
    assert_eq!(srv.patch(&loc, &small, None).await.status, 202);
    let res = srv.put(&param(&loc, "digest", &small_digest), &[]).await;
    assert_eq!(res.status, 201);
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (1, 0, 0)
    );
    assert_eq!(srv.get(&path(&res.location())).await.body, small);

    // 2. Single-part streamed upload (> 128 KiB inline threshold, < 256 KiB CDC threshold)
    // computes streaming SHA-256 on ingress and clones with 0 get_range calls.
    let streamed = pattern(192 * 1024, 47);
    let streamed_digest = digest(&streamed);
    let loc = srv.begin("fast-stream").await;
    let res = srv
        .put(&param(&loc, "digest", &streamed_digest), &streamed)
        .await;
    assert_eq!(res.status, 201);
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (2, 0, 0)
    );
    assert_eq!(srv.get(&path(&res.location())).await.body, streamed);

    // 3. Mismatched digest on streamed upload returns 400 DIGEST_INVALID with 0 get_range calls.
    let loc = srv.begin("bad-stream").await;
    let bad = srv
        .put(&param(&loc, "digest", &digest(b"mismatch")), &streamed)
        .await;
    assert_eq!(bad.status, 400);
    assert_eq!(bad.error_code(), "DIGEST_INVALID");
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (2, 0, 0)
    );
    assert_eq!(srv.del(&path(&loc)).await.status, 204);

    // 4. Tampered object version between upload and finish triggers fallback get_range
    // verification and fails closed with 400 DIGEST_INVALID (never cloning tampered bytes).
    let original = pattern(64 * 1024, 73);
    let tampered = pattern(64 * 1024, 74);
    let orig_digest = digest(&original);
    let loc = srv.begin("tampered").await;
    assert_eq!(srv.patch(&loc, &original, None).await.status, 202);
    let staged = objs
        .list_objects(DATASET, "upload-data/", None, 128)
        .unwrap()
        .objects
        .pop()
        .unwrap();
    let replaced = objs
        .put_object_bytes(DATASET, &staged.key, &tampered, ObjectCondition::Any, &[])
        .unwrap();
    assert_ne!(replaced.version, staged.version);
    assert_eq!(replaced.size, staged.size);

    let res = srv.put(&param(&loc, "digest", &orig_digest), &[]).await;
    assert_eq!(res.status, 400);
    assert_eq!(res.error_code(), "DIGEST_INVALID");
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (2, 1, original.len() as u64)
    );
    assert_eq!(
        srv.head(&format!("/v2/tampered/blobs/{orig_digest}"))
            .await
            .status,
        404
    );
    assert_eq!(srv.del(&path(&loc)).await.status, 204);
    srv.stop().await;
}
