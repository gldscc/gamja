use super::*;
use crate::{
    Pool,
    branch::BranchStore,
    gc::{OnlineGcConfig, OnlineGcEngine},
};
use contracts::{
    BlobPort, OperationAllocator,
    agent::OnlineGcRequest,
    branch::BranchId,
    frames::VerifiedBlobSource,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedInodeKind, ProjectedSourceObject, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionSource,
    },
};
use model::{
    CommittedObject, DatasetId, Error, ObjectCondition, ObjectReference, OperationDecision,
    OperationId, PreparedReceipt, Result,
};
use std::{
    io::{Cursor, Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use volume::Limits;

fn fast_sync_enabled() -> bool {
    std::env::var_os("GAMJA_TEST_FAST_SYNC").is_some_and(|v| v == "1")
}

fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn prepare_committed_span_bytes(
    pool: &Pool,
    dataset: DatasetId,
    op: u128,
    logical_offset: u64,
    bytes: &[u8],
) -> Result<(PreparedReceipt, ProjectedChunkSpan)> {
    let op_id = OperationId(op);
    let receipt = pool
        .blob()
        .prepare(dataset, op_id, &mut Cursor::new(bytes))?;
    pool.blob()
        .apply_decision(&OperationDecision::Committed(CommittedObject {
            dataset_id: dataset,
            key: format!("src/{op}"),
            generation: 1,
            receipt: receipt.clone(),
        }))?;
    let span = ProjectedChunkSpan::from_receipt(logical_offset, bytes.len() as u64, &receipt);
    Ok((receipt, span))
}

fn owner_rbac(read_only_for_non_owners: bool) -> ProjectionRbacScope {
    ProjectionRbacScope {
        owner_principal: "alice".into(),
        allowed_principals: vec!["bob".into()],
        allow_read_roles: vec!["analyst".into()],
        allow_write_roles: vec!["ml-writer".into()],
        read_only_for_non_owners,
    }
}

struct CountingBlobSpy {
    inner: Arc<crate::blob::NativeBlob>,
    read_calls: Arc<Mutex<Vec<(u128, u64, u64)>>>,
    use_verified_frames: bool,
}

struct SpyFrameSource {
    inner: Arc<crate::blob::NativeBlob>,
    read_calls: Arc<Mutex<Vec<(u128, u64, u64)>>>,
}

impl VerifiedBlobSource for SpyFrameSource {
    fn read_range_frames(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.read_calls
            .lock()
            .unwrap()
            .push((receipt.operation_id.0, offset, length));
        self.inner
            .verified_frames()
            .unwrap()
            .read_range_frames(receipt, offset, length, sink)
    }
}

struct SpyBlobWithFrames {
    spy: CountingBlobSpy,
    frames: SpyFrameSource,
}

impl BlobPort for SpyBlobWithFrames {
    fn verified_frames(&self) -> Option<&dyn VerifiedBlobSource> {
        self.spy
            .use_verified_frames
            .then_some(&self.frames as &dyn VerifiedBlobSource)
    }

    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        self.spy.inner.prepare(dataset, operation, input)
    }

    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.spy
            .read_calls
            .lock()
            .unwrap()
            .push((receipt.operation_id.0, offset, length));
        self.spy.inner.read_range(receipt, offset, length, output)
    }

    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        self.spy.inner.apply_decision(decision)
    }
}

#[test]
fn zero_copy_mount_is_o1_with_virtual_posix_tree() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("mount.img"), 128 << 20, Limits::default())?;
    let proj = pool.projection_store();

    // Prepare 2 MiB of source data across 2 S3-backed objects BEFORE mounting.
    let payload_a = pattern_bytes(1024 * 1024, 11);
    let payload_b = pattern_bytes(1024 * 1024, 22);
    let (_, span_a) = prepare_committed_span_bytes(&pool, DatasetId(1), 1001, 0, &payload_a)?;
    let (_, span_b) = prepare_committed_span_bytes(&pool, DatasetId(1), 1002, 0, &payload_b)?;

    let before_tel = pool.raw_store().telemetry();
    let started = Instant::now();
    let pref = proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse("lake-mount-1")?,
        export_path: "/lake/analytics".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "analytics".into(),
            prefix: "parquet/".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: owner_rbac(true),
        entries: vec![
            ProjectedSourceObject {
                logical_path: "2026/11/part-000.parquet".into(),
                size_bytes: payload_a.len() as u64,
                chunks: vec![span_a],
            },
            ProjectedSourceObject {
                logical_path: "2026/11/part-001.parquet".into(),
                size_bytes: payload_b.len() as u64,
                chunks: vec![span_b],
            },
        ],
    }))?;
    let elapsed = started.elapsed();
    let after_tel = pool.raw_store().telemetry();

    let logical_delta = after_tel.write_bytes.saturating_sub(before_tel.write_bytes);
    assert_eq!(pref.copied_bytes, 0);
    assert_eq!(pref.file_count, 2);
    assert_eq!(pref.dir_count, 3); // /, /2026, /2026/11
    assert_eq!(pref.total_bytes, (payload_a.len() + payload_b.len()) as u64);
    assert!(
        logical_delta < 4096,
        "mount must write metadata only (< 4 KiB), wrote {logical_delta} bytes for 2 MiB dataset"
    );
    if fast_sync_enabled() {
        assert!(
            elapsed.as_millis() < 25,
            "mount under fast-sync exceeded 25ms: {elapsed:?}"
        );
    }

    // Verify POSIX tree: / = inode 1 -> 2026 -> 11 -> part-000.parquet, part-001.parquet.
    let pid = &pref.projection_id;
    let root = proj.getattr(pid, 1, "alice", &[])?;
    assert_eq!(root.kind, ProjectedInodeKind::Directory);
    assert_eq!(root.full_path, "/");

    let root_entries = proj.readdir(pid, 1, "alice", &[])?;
    assert_eq!(root_entries.len(), 1);
    assert_eq!(root_entries[0].name, "2026");

    let dir_11 = proj.lookup(pid, root_entries[0].inode, "11", "alice", &[])?;
    assert_eq!(dir_11.full_path, "/2026/11");

    let files = proj.readdir(pid, dir_11.inode, "alice", &[])?;
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].name, "part-000.parquet");
    assert_eq!(files[1].name, "part-001.parquet");
    assert_eq!(files[0].size_bytes, payload_a.len() as u64);

    let listed = proj.list_projections()?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].projection_id, *pid);
    Ok(())
}

#[test]
fn log_chunks_random_range_seek_reads_only_intersecting_chunks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("seek.img"), 128 << 20, Limits::default())?;

    // Build an OCI/S3 file from 16 distinct 32 KiB chunks = 512 KiB total.
    let chunk_size = 32 * 1024;
    let chunk_count = 16usize;
    let mut full_expected = Vec::with_capacity(chunk_size * chunk_count);
    let mut spans = Vec::with_capacity(chunk_count);
    for i in 0..chunk_count {
        let chunk_bytes = pattern_bytes(chunk_size, 5000 + i as u64);
        let op = 2000 + i as u128;
        let (_, span) = prepare_committed_span_bytes(
            &pool,
            DatasetId(2),
            op,
            (i * chunk_size) as u64,
            &chunk_bytes,
        )?;
        full_expected.extend_from_slice(&chunk_bytes);
        spans.push(span);
    }

    let read_calls = Arc::new(Mutex::new(Vec::new()));
    let spy = Arc::new(SpyBlobWithFrames {
        spy: CountingBlobSpy {
            inner: pool.blob(),
            read_calls: Arc::clone(&read_calls),
            use_verified_frames: true,
        },
        frames: SpyFrameSource {
            inner: pool.blob(),
            read_calls: Arc::clone(&read_calls),
        },
    });
    let allocator: Arc<dyn OperationAllocator + Send + Sync> = pool.blob();
    let proj = ProjectionStore::with_blob_port(pool.raw_store(), spy, allocator);

    let pid = ProjectionId::parse("oci-model-weights")?;
    proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: pid.clone(),
        export_path: "/oci/weights".into(),
        source: ProjectionSource::OciRepositoryTag {
            repository: "models/llama".into(),
            reference: "v1".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: owner_rbac(true),
        entries: vec![ProjectedSourceObject {
            logical_path: "layers/model.safetensors".into(),
            size_bytes: full_expected.len() as u64,
            chunks: spans,
        }],
    }))?;

    let layers_dir = proj.lookup(&pid, 1, "layers", "alice", &[])?;
    let file_node = proj.lookup(&pid, layers_dir.inode, "model.safetensors", "alice", &[])?;

    // Seek across boundary between chunk 9 and chunk 10: [9*32KiB + 28KiB .. 10*32KiB + 6KiB).
    let seek_offset = (9 * chunk_size + 28 * 1024) as u64;
    let seek_len = (10 * 1024) as u64;
    read_calls.lock().unwrap().clear();
    let mut got = Vec::new();
    let n = proj.read_range(
        &pid,
        file_node.inode,
        seek_offset,
        seek_len,
        ProjectionActor::new("alice", &[]),
        &mut got,
    )?;
    assert_eq!(n, seek_len);
    assert_eq!(
        got,
        full_expected[seek_offset as usize..(seek_offset + seek_len) as usize]
    );

    // Must ONLY touch op 2009 and op 2010 (2 out of 16 chunks!).
    let calls = read_calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![(2009, 28 * 1024, 4 * 1024), (2010, 0, 6 * 1024),]
    );

    // Single-chunk interior read at chunk 14: [14*32KiB + 100 .. + 512).
    let single_off = (14 * chunk_size + 100) as u64;
    read_calls.lock().unwrap().clear();
    got.clear();
    proj.read_range(
        &pid,
        file_node.inode,
        single_off,
        512,
        ProjectionActor::new("alice", &[]),
        &mut got,
    )?;
    assert_eq!(
        got,
        full_expected[single_off as usize..single_off as usize + 512]
    );
    let calls_single = read_calls.lock().unwrap().clone();
    assert_eq!(calls_single, vec![(2014, 100, 512)]);
    assert_eq!(pool.blob().frame_read_stats().chunks, 3);
    Ok(())
}

#[test]
fn cow_branch_overlay_isolates_mutations_and_readonly_fails_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("cow.img"), 128 << 20, Limits::default())?;
    let proj = pool.projection_store();
    let objects = pool.user_objects();

    // Create a real source S3 object and mount it in ReadOnly + CowBranchOverlay projections.
    let src_bytes = pattern_bytes(16 * 1024, 777);
    let src_obj = objects.put_object(
        DatasetId(10),
        "dataset/train.csv",
        &mut Cursor::new(&src_bytes),
        ObjectCondition::Any,
        &[],
    )?;
    let ObjectReference::Blob(ref src_receipt) = src_obj.reference else {
        panic!("expected blob receipt");
    };
    let src_span = ProjectedChunkSpan::from_receipt(0, src_bytes.len() as u64, src_receipt);

    // 1. ReadOnly projection fails closed on all mutations.
    let ro_id = ProjectionId::parse("ro-view")?;
    proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ro_id.clone(),
        export_path: "/ro".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "ml-data".into(),
            prefix: "".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: owner_rbac(false),
        entries: vec![ProjectedSourceObject {
            logical_path: "dataset/train.csv".into(),
            size_bytes: src_bytes.len() as u64,
            chunks: vec![src_span.clone()],
        }],
    }))?;
    let ro_dir = proj.lookup(&ro_id, 1, "dataset", "alice", &[])?;
    let ro_file = proj.lookup(&ro_id, ro_dir.inode, "train.csv", "alice", &[])?;
    assert!(matches!(
        proj.write_overlay(
            &ro_id,
            ro_file.inode,
            0,
            b"nope",
            ProjectionActor::new("alice", &[]),
        ),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.create_overlay_file(&ro_id, 1, "new.txt", 0o644, "alice", &[]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.mkdir_overlay(&ro_id, 1, "newdir", 0o755, "alice", &[]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.unlink_overlay(&ro_id, ro_dir.inode, "train.csv", "alice", &[]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.rename_overlay(
            &ro_id,
            ro_dir.inode,
            "train.csv",
            1,
            "moved.csv",
            ProjectionActor::new("alice", &[]),
        ),
        Err(Error::Unauthorized)
    ));

    // 2. CowBranchOverlay projection isolates writes/create/mkdir/rename/unlink to \x82br/<branch_id>/.
    let branch_id = BranchId::parse("exp/proj-overlay")?;
    let cow_id = ProjectionId::parse("cow-view")?;
    proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: cow_id.clone(),
        export_path: "/cow".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "ml-data".into(),
            prefix: "".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: branch_id.clone(),
        },
        rbac: owner_rbac(false),
        entries: vec![ProjectedSourceObject {
            logical_path: "dataset/train.csv".into(),
            size_bytes: src_bytes.len() as u64,
            chunks: vec![src_span],
        }],
    }))?;

    let cow_dir = proj.lookup(&cow_id, 1, "dataset", "alice", &[])?;
    let cow_file = proj.lookup(&cow_id, cow_dir.inode, "train.csv", "alice", &[])?;

    // Partial write inside train.csv [4096 .. 4109) leaves prefix & suffix zero-copy from S3 receipt.
    let patch = b"PATCHED_SLICE";
    let writer_roles = [String::from("ml-writer")];
    let written = proj.write_overlay(
        &cow_id,
        cow_file.inode,
        4096,
        patch,
        ProjectionActor::new("dave", &writer_roles),
    )?;
    assert_eq!(written, patch.len() as u64);

    let mut projected_full = Vec::new();
    proj.read_range(
        &cow_id,
        cow_file.inode,
        0,
        src_bytes.len() as u64,
        ProjectionActor::new("alice", &[]),
        &mut projected_full,
    )?;
    let mut expected_cow = src_bytes.clone();
    expected_cow[4096..4096 + patch.len()].copy_from_slice(patch);
    assert_eq!(projected_full, expected_cow);

    // Underlying S3 object AND ReadOnly projection remain 100% untouched!
    let mut s3_check = Vec::new();
    objects.get_range(&src_obj, 0, src_obj.size, &mut s3_check)?;
    assert_eq!(s3_check, src_bytes);

    let mut ro_check = Vec::new();
    proj.read_range(
        &ro_id,
        ro_file.inode,
        0,
        src_bytes.len() as u64,
        ProjectionActor::new("alice", &[]),
        &mut ro_check,
    )?;
    assert_eq!(ro_check, src_bytes);

    // mkdir + create + write + rename + unlink inside overlay.
    let sub = proj.mkdir_overlay(&cow_id, 1, "notes", 0o755, "alice", &[])?;
    let note = proj.create_overlay_file(&cow_id, sub.inode, "draft.txt", 0o644, "alice", &[])?;
    proj.write_overlay(
        &cow_id,
        note.inode,
        0,
        b"hello-overlay",
        ProjectionActor::new("alice", &[]),
    )?;
    proj.rename_overlay(
        &cow_id,
        sub.inode,
        "draft.txt",
        sub.inode,
        "final.txt",
        ProjectionActor::new("alice", &[]),
    )?;
    let renamed = proj.lookup(&cow_id, sub.inode, "final.txt", "alice", &[])?;
    let mut note_data = Vec::new();
    proj.read_range(
        &cow_id,
        renamed.inode,
        0,
        64,
        ProjectionActor::new("alice", &[]),
        &mut note_data,
    )?;
    assert_eq!(note_data, b"hello-overlay");

    proj.unlink_overlay(&cow_id, cow_dir.inode, "train.csv", "alice", &[])?;
    assert!(matches!(
        proj.lookup(&cow_id, cow_dir.inode, "train.csv", "alice", &[]),
        Err(Error::NotFound)
    ));
    // S3 source still intact even after unlinking in overlay!
    s3_check.clear();
    objects.get_range(&src_obj, 0, src_obj.size, &mut s3_check)?;
    assert_eq!(s3_check, src_bytes);

    // Confirm mutations live inside BranchStore's \x82br/<branch_id>/ overlay.
    let branch_ref = BranchStore::new(pool.raw_store()).get_branch(&branch_id)?;
    assert!(branch_ref.overlay_key_count > 0);
    Ok(())
}

#[test]
fn rbac_reopen_durability_and_online_gc_root_protection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("durable.img");
    let clock = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_clone = Arc::clone(&clock);
    let pid = ProjectionId::parse("durable-proj")?;
    let branch_id = BranchId::parse("durable-cow")?;
    let file_bytes = pattern_bytes(64 * 1024, 999);
    let file_inode_id;

    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let objects = pool.user_objects();
        let obj = objects.put_object(
            DatasetId(1),
            "models/checkpoint.bin",
            &mut Cursor::new(&file_bytes),
            ObjectCondition::Any,
            &[],
        )?;
        let ObjectReference::Blob(receipt) = obj.reference else {
            panic!("expected blob receipt");
        };
        let span = ProjectedChunkSpan::from_receipt(0, file_bytes.len() as u64, &receipt);

        let proj = pool
            .projection_store()
            .with_clock(Arc::new(move || clock_clone.load(Ordering::Relaxed)));
        proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: pid.clone(),
            export_path: "/models".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "models".into(),
                prefix: "".into(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
            rbac: owner_rbac(false),
            entries: vec![ProjectedSourceObject {
                logical_path: "checkpoint.bin".into(),
                size_bytes: file_bytes.len() as u64,
                chunks: vec![span],
            }],
        }))?;
        let file_node = proj.lookup(&pid, 1, "checkpoint.bin", "alice", &[])?;
        file_inode_id = file_node.inode;

        // RBAC enforcement:
        // - eve (unlisted) denied read & write
        assert!(matches!(
            proj.getattr(&pid, 1, "eve", &[]),
            Err(Error::Unauthorized)
        ));
        // - bob (allowed_principals, no write role) can read, denied write (fail-closed!)
        assert!(proj.lookup(&pid, 1, "checkpoint.bin", "bob", &[]).is_ok());
        assert!(matches!(
            proj.write_overlay(
                &pid,
                file_inode_id,
                0,
                b"bad",
                ProjectionActor::new("bob", &[]),
            ),
            Err(Error::Unauthorized)
        ));
        // - carol (allow_read_roles = analyst) can read, denied write
        assert!(
            proj.getattr(&pid, file_inode_id, "carol", &["analyst".into()])
                .is_ok()
        );
        assert!(matches!(
            proj.create_overlay_file(&pid, 1, "x", 0o644, "carol", &["analyst".into()]),
            Err(Error::Unauthorized)
        ));

        // Write via authorized writer role, then delete original S3 object & seal segment!
        let writer_roles = [String::from("ml-writer")];
        proj.write_overlay(
            &pid,
            file_inode_id,
            1024,
            b"SURVIVE_GC",
            ProjectionActor::new("dave", &writer_roles),
        )?;
        objects.delete_object(DatasetId(1), "models/checkpoint.bin", ObjectCondition::Any)?;
        pool.raw_store().seal_active_data_segments()?;

        // Online GC MUST protect the active projection's base + overlay receipts!
        let gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
        let gc_report = gc.run_once(OnlineGcRequest::default())?;
        assert!(gc_report.ran);
        assert_eq!(gc_report.reclaimed_bytes, 0);
    }

    // Reopen Pool and verify durability of projection, overlay write, and RBAC.
    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let proj = pool.projection_store();
    let pref = proj.get_projection(&pid)?;
    assert_eq!(pref.created_at_ms, 1_700_000_000_000);
    assert_eq!(pref.copied_bytes, 0);

    let mut out = Vec::new();
    proj.read_range(
        &pid,
        file_inode_id,
        0,
        file_bytes.len() as u64,
        ProjectionActor::new("bob", &[]),
        &mut out,
    )?;
    let mut expected = file_bytes;
    expected[1024..1034].copy_from_slice(b"SURVIVE_GC");
    assert_eq!(out, expected);

    // Unmount projection + delete branch -> Online GC reclaims segments cleanly!
    proj.delete_projection(&DeleteProjectionReq {
        projection_id: pid.clone(),
    })?;
    assert!(matches!(proj.get_projection(&pid), Err(Error::NotFound)));
    BranchStore::new(pool.raw_store()).delete_branch(&contracts::DeleteBranchReq { branch_id })?;

    let gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let reclaimed = gc.run_once(OnlineGcRequest::default())?;
    assert!(reclaimed.ran);
    assert!(
        reclaimed.reclaimed_bytes >= volume::SEGMENT_BYTES,
        "expected Online GC to reclaim deleted projection segments, got {reclaimed:?}"
    );
    Ok(())
}

#[test]
fn readdir_page_readonly_empty_exact_mid_cursor_and_multipage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("readdir_ro.img"),
        128 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store();
    let payload = pattern_bytes(1024, 31337);
    let (_, span) = prepare_committed_span_bytes(&pool, DatasetId(1), 5001, 0, &payload)?;

    let pid = ProjectionId::parse("readdir-ro")?;
    let mut entries = Vec::new();
    for idx in 0..10 {
        entries.push(ProjectedSourceObject {
            logical_path: format!("data/f{idx:02}.bin"),
            size_bytes: payload.len() as u64,
            chunks: vec![span.clone()],
        });
    }
    entries.push(ProjectedSourceObject {
        logical_path: "data/sub/nested.bin".into(),
        size_bytes: payload.len() as u64,
        chunks: vec![span],
    });

    proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: pid.clone(),
        export_path: "/readdir-ro".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: "".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: owner_rbac(true),
        entries,
    }))?;

    let data_dir = proj.lookup(&pid, 1, "data", "alice", &[])?;
    let sub_dir = proj.lookup(&pid, data_dir.inode, "sub", "alice", &[])?;
    let nested_file = proj.lookup(&pid, sub_dir.inode, "nested.bin", "alice", &[])?;

    // Error boundaries: zero limit, non-directory inode, unknown inode, unauthorized user.
    assert!(matches!(
        proj.readdir_page(&pid, data_dir.inode, None, 0, "alice", &[]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        proj.readdir_page(&pid, nested_file.inode, None, 4, "alice", &[]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        proj.readdir_page(&pid, 999_999, None, 4, "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        proj.readdir_page(&pid, data_dir.inode, None, 4, "eve", &[]),
        Err(Error::Unauthorized)
    ));

    // Empty directory returns empty + eof=true.
    let empty_pid = ProjectionId::parse("readdir-empty")?;
    proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: empty_pid.clone(),
        export_path: "/empty".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: "".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: owner_rbac(true),
        entries: Vec::new(),
    }))?;
    let empty_page = proj.readdir_page(&empty_pid, 1, None, 8, "alice", &[])?;
    assert!(empty_page.entries.is_empty());
    assert!(empty_page.eof);

    // Exact limit matches total count (11 entries in /data).
    let exact_page = proj.readdir_page(&pid, data_dir.inode, None, 11, "alice", &[])?;
    assert_eq!(exact_page.entries.len(), 11);
    assert!(exact_page.eof);

    // Mid-cursor boundaries: exact existing name, non-existent gap name, past-end cursor.
    let after_f04 = proj.readdir_page(&pid, data_dir.inode, Some("f04.bin"), 3, "alice", &[])?;
    let got_after_f04: Vec<&str> = after_f04.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(got_after_f04, vec!["f05.bin", "f06.bin", "f07.bin"]);
    assert!(!after_f04.eof);

    let after_gap = proj.readdir_page(&pid, data_dir.inode, Some("f04.bin~"), 2, "alice", &[])?;
    let got_after_gap: Vec<&str> = after_gap.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(got_after_gap, vec!["f05.bin", "f06.bin"]);
    assert!(!after_gap.eof);

    let past_end = proj.readdir_page(&pid, data_dir.inode, Some("zzz"), 5, "alice", &[])?;
    assert!(past_end.entries.is_empty());
    assert!(past_end.eof);

    // Multi-page iteration with limit=3 matches full readdir sorted by name.
    let mut full = proj.readdir(&pid, data_dir.inode, "alice", &[])?;
    full.sort_by(|a, b| a.name.cmp(&b.name));
    let mut paged = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = proj.readdir_page(&pid, data_dir.inode, cursor.as_deref(), 3, "alice", &[])?;
        assert!(page.entries.len() <= 3);
        cursor = page.entries.last().map(|n| n.name.clone());
        paged.extend(page.entries);
        if page.eof {
            break;
        }
    }
    assert_eq!(paged, full);
    Ok(())
}

#[test]
fn readdir_page_cow_overlay_reflects_mutations_and_tombstones() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("readdir_cow.img"),
        128 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store();
    let payload = pattern_bytes(1024, 424242);
    let (_, span) = prepare_committed_span_bytes(&pool, DatasetId(1), 6001, 0, &payload)?;

    let pid = ProjectionId::parse("readdir-cow")?;
    let branch_id = BranchId::parse("exp/readdir-cow")?;
    proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: pid.clone(),
        export_path: "/readdir-cow".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: "".into(),
        },
        mode: ProjectionMode::CowBranchOverlay { branch_id },
        rbac: owner_rbac(false),
        entries: vec![
            ProjectedSourceObject {
                logical_path: "b_base.txt".into(),
                size_bytes: payload.len() as u64,
                chunks: vec![span.clone()],
            },
            ProjectedSourceObject {
                logical_path: "d_base.txt".into(),
                size_bytes: payload.len() as u64,
                chunks: vec![span.clone()],
            },
            ProjectedSourceObject {
                logical_path: "f_base.txt".into(),
                size_bytes: payload.len() as u64,
                chunks: vec![span],
            },
        ],
    }))?;

    proj.create_overlay_file(&pid, 1, "a_new.txt", 0o644, "alice", &[])?;
    proj.create_overlay_file(&pid, 1, "c_new.txt", 0o644, "alice", &[])?;
    proj.mkdir_overlay(&pid, 1, "e_dir", 0o755, "alice", &[])?;
    proj.unlink_overlay(&pid, 1, "d_base.txt", "alice", &[])?;
    proj.rename_overlay(
        &pid,
        1,
        "f_base.txt",
        1,
        "g_renamed.txt",
        ProjectionActor::new("alice", &[]),
    )?;

    let mut full = proj.readdir(&pid, 1, "alice", &[])?;
    full.sort_by(|a, b| a.name.cmp(&b.name));
    let expected_names: Vec<&str> = full.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(
        expected_names,
        vec![
            "a_new.txt",
            "b_base.txt",
            "c_new.txt",
            "e_dir",
            "g_renamed.txt"
        ]
    );

    // Page size 2 across 5 live entries: [2, 2, 1], eof = [false, false, true].
    let p1 = proj.readdir_page(&pid, 1, None, 2, "alice", &[])?;
    assert!(!p1.eof);
    let p2 = proj.readdir_page(&pid, 1, Some(&p1.entries[1].name), 2, "alice", &[])?;
    assert!(!p2.eof);
    let p3 = proj.readdir_page(&pid, 1, Some(&p2.entries[1].name), 2, "alice", &[])?;
    assert!(p3.eof);
    let mut combined = Vec::new();
    combined.extend(p1.entries);
    combined.extend(p2.entries);
    combined.extend(p3.entries);
    assert_eq!(combined, full);

    // Mid-cursor on tombstoned key skips cleanly to subsequent live entries.
    let after_tombstone = proj.readdir_page(&pid, 1, Some("d_base.txt"), 2, "alice", &[])?;
    let names_after_tombstone: Vec<&str> = after_tombstone
        .entries
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(names_after_tombstone, vec!["e_dir", "g_renamed.txt"]);
    assert!(after_tombstone.eof);
    Ok(())
}
