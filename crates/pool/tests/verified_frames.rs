use contracts::{
    ObjectService,
    frames::{FrameCredit, FrameSink},
};
use model::{DatasetId, ObjectCondition, Result};
use std::sync::Arc;
#[derive(Default)]
struct Sink {
    data: Vec<u8>,
    copied: usize,
}
impl FrameSink for Sink {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: bytes::Bytes) -> Result<()> {
        self.data.extend_from_slice(&bytes);
        Ok(())
    }
    fn push_copy(&mut self, c: FrameCredit, bytes: &[u8]) -> Result<()> {
        self.copied += bytes.len();
        self.push(c, bytes::Bytes::copy_from_slice(bytes))
    }
}
#[test]
fn native_protocol_scopes_and_shared_files_use_owned_frames_and_overlay_falls_back_before_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool.img");
    let pool =
        pool::Pool::create_image(&path, 256 * 1024 * 1024, volume::Limits::default()).unwrap();
    let dataset = DatasetId(7);
    let objects = pool.tenant_protocol_objects("frames").unwrap();
    let other = pool.tenant_protocol_objects("other").unwrap();
    let data = vec![5; 800000];
    let object = objects
        .put_object(
            dataset,
            "blob",
            &mut &data[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let mut sink = Sink::default();
    objects
        .verified_frames(&object)
        .unwrap()
        .get_range_frames(&object, 0, object.size, &mut sink)
        .unwrap();
    assert_eq!(sink.data, data);
    assert_eq!(sink.copied, 0);
    assert!(matches!(
        other.head_object(dataset, "blob"),
        Err(model::Error::NotFound)
    ));
    let model::ObjectReference::Blob(receipt) = object.reference else {
        panic!("expected a native Blob receipt");
    };
    let files = pool.filesystem(dataset, true).unwrap();
    let shared = objects::FileObjects::new(files.clone()).unwrap();
    let object = shared
        .put_object(
            dataset,
            "shared",
            &mut &data[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let before = pool.blob().frame_read_stats();
    let mut sink = Sink::default();
    shared
        .verified_frames(&object)
        .unwrap()
        .get_range_frames(&object, 0, object.size, &mut sink)
        .unwrap();
    assert_eq!(sink.data, data);
    assert_eq!(sink.copied, 0);
    assert!(pool.blob().frame_read_stats().chunks > before.chunks);
    let blob = pool.blob();
    let busy: Vec<_> = (0..4).map(|_| blob.manifest(&receipt).unwrap()).collect();
    assert!(matches!(
        blob.manifest(&receipt),
        Err(model::Error::ResourceExhausted(_))
    ));
    let opened = shared.open_read(dataset, "shared").unwrap().unwrap();
    drop(busy);
    drop(blob);
    assert!(opened.body.supports_frames());
    let inode = files.lookup(files.root(), "shared").unwrap();
    files.write(inode, 100, b"patched").unwrap();
    let mut selected = Sink::default();
    opened
        .body
        .frames(0, opened.object.size, &mut selected)
        .unwrap();
    assert_eq!(selected.data, data);
    assert_eq!(selected.copied, 0);
    assert!(
        shared
            .verified_frames(&object)
            .unwrap()
            .get_range_frames(&object, 0, object.size, &mut Sink::default())
            .is_err()
    );
    let patched = shared.head_object(dataset, "shared").unwrap();
    let mut sink = Sink::default();
    shared
        .verified_frames(&patched)
        .unwrap()
        .get_range_frames(&patched, 0, patched.size, &mut sink)
        .unwrap();
    let mut expected = data.clone();
    expected[100..107].copy_from_slice(b"patched");
    assert_eq!(sink.data, expected);
    assert_eq!(sink.copied, expected.len());
    files
        .setattr(
            inode,
            &filesystem::model::SetAttributes {
                size: Some(900000),
                ..Default::default()
            },
        )
        .unwrap();
    let extended = shared.head_object(dataset, "shared").unwrap();
    let mut sink = Sink::default();
    shared
        .verified_frames(&extended)
        .unwrap()
        .get_range_frames(&extended, 799990, 100010, &mut sink)
        .unwrap();
    assert_eq!(&sink.data[..10], &[5; 10]);
    assert!(sink.data[10..].iter().all(|b| *b == 0));
    assert_eq!(sink.copied, 100010);
    let mut wrong = extended.clone();
    if let model::ObjectReference::File(ref mut r) = wrong.reference {
        r.export_id[0] ^= 1;
    }
    let mut sink = Sink::default();
    assert!(
        shared
            .verified_frames(&wrong)
            .unwrap()
            .get_range_frames(&wrong, 0, 1, &mut sink)
            .is_err()
    );
    assert!(sink.data.is_empty());
    drop((shared, files, objects, other, pool));
    let pool = pool::Pool::open(std::slice::from_ref(&path), volume::Limits::default()).unwrap();
    let files = pool.filesystem(dataset, false).unwrap();
    let shared = Arc::new(objects::FileObjects::new(files).unwrap());
    let current = shared.head_object(dataset, "shared").unwrap();
    let mut sink = Sink::default();
    shared
        .verified_frames(&current)
        .unwrap()
        .get_range_frames(&current, 100, 7, &mut sink)
        .unwrap();
    assert_eq!(sink.data, b"patched");
}

#[test]
fn one_view_profile_selects_legacy_before_output_across_native_object_wrappers() {
    use contracts::BlobPort;
    let dir = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        dir.path().join("one-view.img"),
        256 * 1024 * 1024,
        volume::Limits {
            max_read_views: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(pool.blob().verified_frames().is_none());
    let dataset = DatasetId(9);
    let data = vec![6; 80000];
    let user = pool.user_objects();
    let scoped = pool.tenant_protocol_objects("one-view").unwrap();
    for service in [&user, &scoped] {
        let object = service
            .put_object(
                dataset,
                "object",
                &mut &data[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        assert!(service.verified_frames(&object).is_none());
        let mut output = Vec::new();
        service
            .get_range(&object, 0, object.size, &mut output)
            .unwrap();
        assert_eq!(output, data);
    }
    let files = pool.filesystem(dataset, true).unwrap();
    let shared = objects::FileObjects::new(files).unwrap();
    let object = shared
        .put_object(
            dataset,
            "shared",
            &mut &data[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(shared.verified_frames(&object).is_none());
    let mut output = Vec::new();
    shared
        .get_range(&object, 0, object.size, &mut output)
        .unwrap();
    assert_eq!(output, data);
    assert_eq!(pool.blob().frame_read_stats().ranges, 0);
}
