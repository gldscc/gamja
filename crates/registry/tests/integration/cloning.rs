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
    lost: AtomicBool,
}

async fn start_clone(
    p: &pool::Pool,
    spool: &std::path::Path,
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
        lost: AtomicBool::new(lost),
    });
    let mut h = HookObjects::new(p.tenant_protocol_objects("clone-blobs").unwrap());
    let (c1, c2) = (ctr.clone(), ctr.clone());
    h.on_read_before = Some(Box::new(move |o, n| {
        if o.key.starts_with("upload-data/") {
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
    let srv = Running::with_stores(objs.clone(), recs.clone(), spool, |_| {}).await;
    (srv, objs, recs, ctr)
}

#[tokio::test]
async fn native_clone_rejects_bad_digest_recovers_lost_reply_and_blocks_corrupted_source() {
    let dir = tempfile::tempdir().unwrap();
    let (img, spool) = (dir.path().join("pool.img"), dir.path().join("spool"));
    let body = pattern(128 * 1024, 17);
    let lost_target;
    {
        let p = pool(&img);
        let (srv, objs, recs, ctr) = start_clone(&p, &spool, true).await;

        // 1. Wrong digest fails SHA read before clone, without quota leak on cancel.
        let loc = srv.begin("wrong").await;
        assert_eq!(
            srv.put(&param(&loc, "digest", &digest(b"wrong")), &body)
                .await
                .status,
            400
        );
        assert_eq!(
            (
                ctr.clones.load(Ordering::Relaxed),
                ctr.reads.load(Ordering::Relaxed)
            ),
            (0, body.len() as u64)
        );
        assert_eq!(srv.del(&path(&loc)).await.status, 204);
        assert_eq!(ctl(recs.as_ref()).1, 0);

        // 2. Lost clone reply is not auto-retried and preserves source + quota across reopen.
        let loc = srv.begin("lost").await;
        lost_target = param(&loc, "digest", &digest(&body));
        assert_eq!(srv.put(&lost_target, &body).await.status, 503);
        assert_eq!(
            (ctr.clones.load(Ordering::Relaxed), ctl(recs.as_ref())),
            (1, (1, body.len() as u64))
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

    // 3. Reopen resolves lost clone reply on explicit retry and cleans source/quota/GC.
    let p = pool::Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let (srv, objs, recs, ctr) = start_clone(&p, &spool, false).await;
    let res = srv.put(&lost_target, &[]).await;
    assert_eq!(
        (res.status, ctr.reads.load(Ordering::Relaxed)),
        (201, body.len() as u64)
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

    // 4. Corrupted private source on disk fails actual read before clone publication.
    let corrupt = pattern(128 * 1024, 99);
    let loc = srv.begin("corrupt").await;
    assert_eq!(
        srv.req("PATCH", &path(&loc), &corrupt, &[], Some("writer"))
            .await
            .status,
        202
    );
    let src = objs
        .list_objects(DATASET, "upload-data/", None, 128)
        .unwrap()
        .objects
        .pop()
        .unwrap();
    let ObjectReference::Blob(rcpt) = src.reference else {
        panic!()
    };
    let loc_addr = {
        let mut cur = p.blob().manifest(&rcpt).unwrap();
        let entry = cur.next_chunk().unwrap().unwrap();
        cur.locator(entry.handle).unwrap().address
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&img)
        .unwrap();
    let off = volume::format::physical(loc_addr).unwrap();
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
    assert_eq!(
        srv.head(&format!("/v2/corrupt/blobs/{d}")).await.status,
        404
    );
    srv.stop().await;
}
