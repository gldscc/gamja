use contracts::ObjectService;
use model::{DatasetId, ObjectCondition};
use volume::Limits;
#[test]
fn removing_a_payload_member_rewrites_locators_and_preserves_dedup_and_restart() {
    let directory = tempfile::tempdir().unwrap();
    let a = directory.path().join("a");
    let b = directory.path().join("b");
    let c = directory.path().join("c");
    let pool = pool::Pool::create_image(&a, 2 << 20, Limits::default()).unwrap();
    pool.raw_store().join_online_image(&b, 512 << 20).unwrap();
    pool.raw_store().join_online_image(&c, 512 << 20).unwrap();
    // Fill control's active capacity so the body has extents on member1.
    let mut source = vec![0; 4 << 20];
    let mut random = 0x123456789abcdefu64;
    for b in &mut source {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        *b = random as u8;
    }
    let object = pool
        .objects()
        .put_object(
            DatasetId(1),
            "body",
            &mut std::io::Cursor::new(&source),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let before = pool.blob().stats().unwrap();
    pool.drain(std::time::Duration::from_secs(3)).unwrap();
    let result = pool::evacuation::remove(&pool, 1, |_, _| Ok(())).unwrap();
    assert!(result.copied_chunks > 0);
    drop(pool);
    assert!(volume::device::Group::open(&[b]).is_err());
    let reopened = pool::Pool::open(&[a, c], Limits::default()).unwrap();
    let after = reopened.blob().stats().unwrap();
    assert_eq!(before.unique_chunks, after.unique_chunks);
    assert_eq!(before.stored_chunk_bytes, after.stored_chunk_bytes);
    let mut bytes = Vec::new();
    reopened
        .objects()
        .get_range(&object, 0, source.len() as u64, &mut bytes)
        .unwrap();
    assert_eq!(bytes, source);
}
