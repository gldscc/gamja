use crate::support::{self, DATASET, TestAuth, begin, client};
use contracts::{
    ObjectService,
    unified_view::{
        CreateProjectionReq, ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort,
        ProjectionRbacScope, ProjectionSource,
    },
};
use model::*;
use registry::{Config, Gateway, OciProjectionOptions};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

struct SpyObjects {
    inner: Arc<dyn ObjectService>,
    cdc_chunk_puts: AtomicU64,
    cdc_chunk_put_bytes: AtomicU64,
    cdc_chunk_reads: AtomicU64,
    cdc_chunk_read_bytes: AtomicU64,
}

impl SpyObjects {
    fn new(inner: Arc<dyn ObjectService>) -> Self {
        Self {
            inner,
            cdc_chunk_puts: AtomicU64::new(0),
            cdc_chunk_put_bytes: AtomicU64::new(0),
            cdc_chunk_reads: AtomicU64::new(0),
            cdc_chunk_read_bytes: AtomicU64::new(0),
        }
    }

    fn reset_counts(&self) {
        self.cdc_chunk_puts.store(0, Ordering::Relaxed);
        self.cdc_chunk_put_bytes.store(0, Ordering::Relaxed);
        self.cdc_chunk_reads.store(0, Ordering::Relaxed);
        self.cdc_chunk_read_bytes.store(0, Ordering::Relaxed);
    }
}

impl ObjectService for SpyObjects {
    fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        self.inner.cloning()
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.inner.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let info = self
            .inner
            .put_object(dataset, key, input, condition, metadata)?;
        if key.starts_with("cdc/chunks/") {
            self.cdc_chunk_puts.fetch_add(1, Ordering::Relaxed);
            self.cdc_chunk_put_bytes
                .fetch_add(info.size, Ordering::Relaxed);
        }
        Ok(info)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if key.starts_with("cdc/chunks/") {
            self.cdc_chunk_puts.fetch_add(1, Ordering::Relaxed);
            self.cdc_chunk_put_bytes
                .fetch_add(input.len() as u64, Ordering::Relaxed);
        }
        self.inner
            .put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        if object.key.starts_with("cdc/chunks/") {
            self.cdc_chunk_reads.fetch_add(1, Ordering::Relaxed);
            self.cdc_chunk_read_bytes
                .fetch_add(length, Ordering::Relaxed);
        }
        self.inner.get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.inner.delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, target)
    }
}

fn pattern_bytes(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

async fn upload_chunked(
    address: std::net::SocketAddr,
    repo: &str,
    payload: &[u8],
    part_size: usize,
) -> String {
    let location = begin(address, repo, "writer").await;
    let mut path = client::path(&location);
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + part_size).min(payload.len());
        let range = format!("{offset}-{}", end - 1);
        let patch = client::call(
            address,
            "PATCH",
            &path,
            &payload[offset..end],
            &[
                ("content-type", "application/octet-stream"),
                ("content-range", &range),
            ],
            Some("writer"),
        )
        .await;
        assert_eq!(patch.status, 202);
        path = client::path(&patch.location());
        offset = end;
    }
    let digest = client::digest(payload);
    let put = client::call(
        address,
        "PUT",
        &client::parameter(&path, "digest", &digest),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(
        put.status,
        201,
        "finish upload failed: {}",
        String::from_utf8_lossy(&put.body)
    );
    digest
}

#[tokio::test]
async fn fastcdc_dedup_range_lazy_pull_and_zero_copy_oci_projection() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        dir.path().join("cdc-pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let spy = Arc::new(SpyObjects::new(
        pool.tenant_protocol_objects("cdc-registry").unwrap(),
    ));
    let records = pool.protocol_records("cdc-registry-state").unwrap();
    let mut config = Config::new(DATASET, dir.path().join("spool"));
    config.cdc_dedup_min_bytes = 64 * 1024;
    let gateway = Gateway::new(spy.clone(), records, config, Arc::new(TestAuth)).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let gw_server = gateway.clone();
    let task = tokio::spawn(async move {
        gw_server
            .serve(listener, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });

    // 1. Upload 512 KiB .safetensors layer v1, then v2 with 4 KiB modified prefix + shared tail.
    let layer_v1 = pattern_bytes(512 * 1024, 4242);
    let mut layer_v2 = Vec::with_capacity(4096 + layer_v1.len());
    layer_v2.extend_from_slice(&pattern_bytes(4096, 9999));
    layer_v2.extend_from_slice(&layer_v1);

    spy.reset_counts();
    let d1 = upload_chunked(address, "models/qwen", &layer_v1, 192 * 1024).await;
    let v1_written = spy.cdc_chunk_put_bytes.load(Ordering::Relaxed);
    assert_eq!(v1_written, layer_v1.len() as u64);

    // Upload v2 sharing the entire 512 KiB body behind a 4 KiB header edit.
    spy.reset_counts();
    let d2 = upload_chunked(address, "models/qwen", &layer_v2, 256 * 1024).await;
    let v2_written = spy.cdc_chunk_put_bytes.load(Ordering::Relaxed);
    assert!(
        v2_written < (layer_v2.len() as u64) / 2,
        "FastCDC must deduplicate overlapping chunks: v2_len={}, physically_written={v2_written}",
        layer_v2.len()
    );

    // Upload identical v1 blob into another repository -> 0 physical chunk bytes written!
    spy.reset_counts();
    let d1_copy = upload_chunked(address, "models/qwen-fork", &layer_v1, 512 * 1024).await;
    assert_eq!(d1_copy, d1);
    assert_eq!(spy.cdc_chunk_puts.load(Ordering::Relaxed), 0);
    assert_eq!(spy.cdc_chunk_put_bytes.load(Ordering::Relaxed), 0);

    // 2. HTTP Range lazy-pull on GET and HEAD (206, Accept-Ranges, Content-Range, 416).
    for (header, expected_range, start, end) in [
        (
            "bytes=0-127",
            format!("bytes 0-127/{}", layer_v1.len()),
            0usize,
            128usize,
        ),
        (
            "bytes=200000-204095",
            format!("bytes 200000-204095/{}", layer_v1.len()),
            200_000,
            204_096,
        ),
        (
            "bytes=-256",
            format!(
                "bytes {}-{}/{}",
                layer_v1.len() - 256,
                layer_v1.len() - 1,
                layer_v1.len()
            ),
            layer_v1.len() - 256,
            layer_v1.len(),
        ),
    ] {
        spy.reset_counts();
        let resp = client::call(
            address,
            "GET",
            &format!("/v2/models/qwen/blobs/{d1}"),
            &[],
            &[("range", header)],
            Some("reader"),
        )
        .await;
        assert_eq!(resp.status, 206);
        assert_eq!(resp.headers["accept-ranges"], "bytes");
        assert_eq!(resp.headers["content-range"], expected_range.as_str());
        assert_eq!(resp.body, layer_v1[start..end]);
        assert!(
            spy.cdc_chunk_read_bytes.load(Ordering::Relaxed) < (layer_v1.len() as u64) / 2,
            "Range lazy-pull must not read entire layer"
        );

        spy.reset_counts();
        let head = client::call(
            address,
            "HEAD",
            &format!("/v2/models/qwen/blobs/{d1}"),
            &[],
            &[("range", header)],
            Some("reader"),
        )
        .await;
        assert_eq!(head.status, 206);
        assert_eq!(head.headers["accept-ranges"], "bytes");
        assert_eq!(head.headers["content-range"], expected_range.as_str());
        assert_eq!(head.headers["content-length"], (end - start).to_string());
        assert!(head.body.is_empty());
        assert_eq!(spy.cdc_chunk_reads.load(Ordering::Relaxed), 0);
    }

    for bad_range in [
        "bytes=9999999-",
        "bytes=500-100",
        "bytes=invalid",
        "bytes=0-1,2-3",
    ] {
        for method in ["GET", "HEAD"] {
            let err = client::call(
                address,
                method,
                &format!("/v2/models/qwen/blobs/{d1}"),
                &[],
                &[("range", bad_range)],
                Some("reader"),
            )
            .await;
            assert_eq!(err.status, 416, "{method} {bad_range}");
            assert_eq!(
                err.headers["content-range"],
                format!("bytes */{}", layer_v1.len())
            );
        }
    }

    // 3. Publish OCI manifest with org.opencontainers.image.title and project zero-copy!
    let empty_cfg = support::blob(address, "models/qwen", b"{}").await;
    let manifest_json = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": empty_cfg,
            "size": 2
        },
        "layers": [{
            "mediaType": "application/octet-stream",
            "digest": d2,
            "size": layer_v2.len(),
            "annotations": {
                "org.opencontainers.image.title": "weights/model.safetensors"
            }
        }]
    }))
    .unwrap();
    let put_m = support::put_manifest(address, "models/qwen", "v2", &manifest_json).await;
    assert_eq!(put_m.status, 201);

    let pid = ProjectionId::parse("qwen-v2-oci").unwrap();
    let spec = gateway
        .extract_projection(
            "models/qwen".into(),
            "v2".into(),
            OciProjectionOptions {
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
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        &spec.source,
        ProjectionSource::OciRepositoryTag { repository, reference }
        if repository == "models/qwen" && reference == "v2"
    ));
    assert_eq!(spec.entries.len(), 1);
    assert_eq!(spec.entries[0].logical_path, "weights/model.safetensors");
    assert!(spec.entries[0].chunks.len() > 1);

    let proj_store = pool.projection_store();
    let pref = proj_store
        .create_projection(&CreateProjectionReq::new(spec))
        .unwrap();
    assert_eq!(pref.copied_bytes, 0);
    assert_eq!(pref.total_bytes, layer_v2.len() as u64);

    let weights_dir = proj_store.lookup(&pid, 1, "weights", "alice", &[]).unwrap();
    let model_node = proj_store
        .lookup(&pid, weights_dir.inode, "model.safetensors", "alice", &[])
        .unwrap();
    let mut got = Vec::new();
    proj_store
        .read_range(
            &pid,
            model_node.inode,
            150_000,
            16_384,
            ProjectionActor::new("bob", &[]),
            &mut got,
        )
        .unwrap();
    assert_eq!(got, layer_v2[150_000..166_384]);

    // 4. Delete v1 from models/qwen -> shared chunks survive for v2 and qwen-fork!
    assert_eq!(
        client::call(
            address,
            "DELETE",
            &format!("/v2/models/qwen/blobs/{d1}"),
            &[],
            &[],
            Some("writer"),
        )
        .await
        .status,
        202
    );
    let fork_full = client::call(
        address,
        "GET",
        &format!("/v2/models/qwen-fork/blobs/{d1}"),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(fork_full.status, 200);
    assert_eq!(fork_full.body, layer_v1);

    let _ = stop.send(());
    task.await.unwrap();
    gateway.quiesce(Duration::from_secs(5)).await.unwrap();
}
