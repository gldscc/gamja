use super::*;
use crate::{Config, Gateway, object::read_meta};
use contracts::{ObjectCloning, ObjectService, object_meta::S3_METADATA_VERSION};
use md5::{Digest, Md5};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt, Result,
};
use parking_lot::Mutex;
use s3s::{S3, S3Request};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

const DOMAIN_ID: [u8; 16] = *b"gamja-s3-clone01";

struct CountingCloneStore {
    objects: Mutex<ObjectMap>,
    next_op: AtomicU64,
    cloning_enabled: AtomicBool,
    max_clone_bytes: AtomicU64,
    clone_calls: AtomicUsize,
    get_range_calls: AtomicUsize,
    put_calls: AtomicUsize,
    last_clone_condition: Mutex<Option<ObjectCondition>>,
}

impl CountingCloneStore {
    fn new(cloning_enabled: bool, max_clone_bytes: u64) -> Self {
        Self {
            objects: Mutex::new(BTreeMap::new()),
            next_op: AtomicU64::new(1),
            cloning_enabled: AtomicBool::new(cloning_enabled),
            max_clone_bytes: AtomicU64::new(max_clone_bytes),
            clone_calls: AtomicUsize::new(0),
            get_range_calls: AtomicUsize::new(0),
            put_calls: AtomicUsize::new(0),
            last_clone_condition: Mutex::new(None),
        }
    }

    fn seed(&self, dataset: DatasetId, key: &str, body: &[u8], meta: &ObjectMeta) -> ObjectInfo {
        let encoded = encode_meta(meta).unwrap();
        let mut cursor = std::io::Cursor::new(body);
        self.insert_object(dataset, key, &mut cursor, ObjectCondition::Any, &encoded)
            .unwrap()
    }

    fn insert_object(
        &self,
        dataset: DatasetId,
        key: &str,
        reader: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        let mut map = self.objects.lock();
        let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
        if !matches_condition(condition, prev) {
            return Err(Error::Conflict("condition".into()));
        }
        let generation = prev.map_or(0, |info| info.generation) + 1;
        let op = OperationId(self.next_op.fetch_add(1, Ordering::Relaxed) as u128);
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: op,
            content_hash: ChunkId::from_bytes(&bytes),
            logical_bytes: bytes.len() as u64,
        };
        let info = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.to_owned(),
                generation,
                receipt,
            },
            metadata.to_vec(),
        )?;
        map.insert((dataset.0, key.to_owned()), (info.clone(), bytes));
        Ok(info)
    }

    fn read_stored(&self, dataset: DatasetId, key: &str) -> (ObjectInfo, Vec<u8>) {
        self.objects
            .lock()
            .get(&(dataset.0, key.to_owned()))
            .cloned()
            .unwrap()
    }
}

fn matches_condition(condition: ObjectCondition, current: Option<&ObjectInfo>) -> bool {
    match condition {
        ObjectCondition::Any => true,
        ObjectCondition::Missing => current.is_none(),
        ObjectCondition::Version(version) => current.is_some_and(|info| info.version == version),
    }
}

impl ObjectCloning for CountingCloneStore {
    fn domain_id(&self) -> [u8; 16] {
        DOMAIN_ID
    }

    fn max_bytes(&self) -> u64 {
        self.max_clone_bytes.load(Ordering::Relaxed)
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.clone_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_clone_condition.lock() = Some(condition);
        if domain != DOMAIN_ID {
            return Err(Error::InvalidArgument("domain mismatch".into()));
        }
        if source.key == target {
            return Err(Error::InvalidArgument(
                "clone source and target are equal".into(),
            ));
        }
        if source.size > self.max_bytes() {
            return Err(Error::InvalidArgument("source exceeds max_bytes".into()));
        }
        let mut map = self.objects.lock();
        let (stored_src, bytes) = map
            .get(&(source.dataset_id.0, source.key.clone()))
            .cloned()
            .ok_or_else(|| Error::Conflict("source disappeared".into()))?;
        if stored_src != *source {
            return Err(Error::Conflict("source version changed".into()));
        }
        let prev = map
            .get(&(source.dataset_id.0, target.to_owned()))
            .map(|(info, _)| info);
        if !matches_condition(condition, prev) {
            return Err(Error::Conflict("target condition mismatch".into()));
        }
        let generation = prev.map_or(0, |info| info.generation) + 1;
        let op = OperationId(self.next_op.fetch_add(1, Ordering::Relaxed) as u128);
        let receipt = PreparedReceipt {
            dataset_id: source.dataset_id,
            operation_id: op,
            content_hash: ChunkId::from_bytes(&bytes),
            logical_bytes: bytes.len() as u64,
        };
        let info = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: source.dataset_id,
                key: target.to_owned(),
                generation,
                receipt,
            },
            application_metadata.to_vec(),
        )?;
        map.insert(
            (source.dataset_id.0, target.to_owned()),
            (info.clone(), bytes),
        );
        Ok(info)
    }
}

impl ObjectService for CountingCloneStore {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.cloning_enabled
            .load(Ordering::Relaxed)
            .then_some(self as &dyn ObjectCloning)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.objects
            .lock()
            .get(&(dataset.0, key.to_owned()))
            .map(|(info, _)| info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.insert_object(dataset, key, input, condition, application_metadata)
            .map(|info| model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        mut input: &[u8],
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.insert_object(dataset, key, &mut input, condition, application_metadata)
            .map(|info| model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        let map = self.objects.lock();
        let (_, bytes) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("range".into()))?;
        let slice = bytes
            .get(offset as usize..end as usize)
            .ok_or(Error::InvalidArgument("range".into()))?;
        output.write_all(slice)?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut map = self.objects.lock();
        let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
        if !matches_condition(condition, prev) {
            return Err(Error::Conflict("condition".into()));
        }
        map.remove(&(dataset.0, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let map = self.objects.lock();
        let mut objects: Vec<ObjectInfo> = map
            .iter()
            .filter(|((ds, k), _)| {
                *ds == dataset.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(limit + 1)
            .map(|(_, (info, _))| info.clone())
            .collect();
        let has_more = objects.len() > limit;
        objects.truncate(limit);
        let next_cursor = has_more
            .then(|| objects.last().map(|info| info.key.clone()))
            .flatten();
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut map = self.objects.lock();
        let (mut info, bytes) = map
            .remove(&(dataset.0, source.to_owned()))
            .ok_or(Error::NotFound)?;
        info.key = destination.to_owned();
        map.insert((dataset.0, destination.to_owned()), (info, bytes));
        Ok(())
    }
}

fn build_gateway(store: Arc<CountingCloneStore>, _dir: &std::path::Path) -> Gateway {
    let mut cfg = Config::new(
        crate::test_support::in_memory_persistent_state(),
        crate::test_support::StaticBucketDirectory::new([
            ("bucket-a", DatasetId(1)),
            ("bucket-b", DatasetId(2)),
        ]),
    );
    cfg.security.credential_provider =
        Some(crate::test_support::AllowAllTestProvider::arc("ak", "sk"));
    Gateway::new(store, cfg).unwrap()
}

fn copy_req(input: CopyObjectInput) -> S3Request<CopyObjectInput> {
    let mut req = S3Request {
        input,
        method: http::Method::PUT,
        uri: http::Uri::from_static("/bucket-a/dst"),
        headers: http::HeaderMap::new(),
        extensions: http::Extensions::new(),
        credentials: Some(s3s::auth::Credentials {
            access_key: "ak".into(),
            secret_key: "sk".into(),
        }),
        region: None,
        service: None,
        trailing_headers: None,
    };
    crate::authentication::insert_test_identity(&mut req, "ak", "user:ak");
    req
}

fn sample_meta(body: &[u8]) -> ObjectMeta {
    ObjectMeta {
        version: S3_METADATA_VERSION,
        etag: model::hex::encode(&Md5::digest(body)),
        content_type: "text/plain".into(),
        content_encoding: Some("gzip".into()),
        metadata: BTreeMap::from([("orig".into(), "value".into())]),
        modified: 1_700_000_000,
        sse_kms: None,
        checksums: BTreeMap::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_bucket_copy_uses_zero_copy_cloning_with_default_and_replaced_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountingCloneStore::new(true, 16 * 1024 * 1024));
    let payload = b"zero-copy-s3-object-body".to_vec();
    let src_meta = sample_meta(&payload);
    store.seed(DatasetId(1), "src.txt", &payload, &src_meta);
    let gw = build_gateway(store.clone(), dir.path());

    // 1. Default metadata copy (same bucket) -> invokes ObjectCloning::clone_object with zero body transfer.
    let mut input = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("dst-copy.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    input.if_none_match = Some(ETagCondition::Any);
    let resp = gw.copy_object(copy_req(input)).await.unwrap();
    assert_eq!(
        resp.output
            .copy_object_result
            .as_ref()
            .and_then(|r| r.e_tag.as_ref()),
        Some(&ETag::Strong(src_meta.etag.clone()))
    );
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.get_range_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.put_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        *store.last_clone_condition.lock(),
        Some(ObjectCondition::Missing)
    );
    let (copied_info, copied_bytes) = store.read_stored(DatasetId(1), "dst-copy.txt");
    let copied_meta = read_meta(&copied_info).unwrap();
    assert_eq!(copied_bytes, payload);
    assert_eq!(copied_meta.etag, src_meta.etag);
    assert_eq!(copied_meta.content_type, "text/plain");
    assert_eq!(copied_meta.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(copied_meta.metadata, src_meta.metadata);

    // 2. Same-bucket copy with MetadataDirective=REPLACE + If-Match -> still zero-copy!
    let mut replace_input = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("dst-copy.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .metadata_directive(Some(MetadataDirective::from_static("REPLACE")))
        .content_type(Some("application/json".into()))
        .metadata(Some(
            [("replaced".to_owned(), "yes".to_owned())]
                .into_iter()
                .collect(),
        ))
        .build()
        .unwrap();
    replace_input.if_match = Some(ETagCondition::ETag(ETag::Strong(src_meta.etag.clone())));
    gw.copy_object(copy_req(replace_input)).await.unwrap();
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 2);
    assert_eq!(store.get_range_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.put_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        *store.last_clone_condition.lock(),
        Some(ObjectCondition::Version(copied_info.version))
    );
    let (replaced_info, replaced_bytes) = store.read_stored(DatasetId(1), "dst-copy.txt");
    let replaced_meta = read_meta(&replaced_info).unwrap();
    assert_eq!(replaced_bytes, payload);
    assert_eq!(replaced_meta.etag, src_meta.etag);
    assert_eq!(replaced_meta.content_type, "application/json");
    assert_eq!(replaced_meta.content_encoding, None);
    assert_eq!(
        replaced_meta.metadata,
        BTreeMap::from([("replaced".into(), "yes".into())])
    );

    // 3. Preconditions are enforced before cloning.
    let mut bad_source = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("dst-precond.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    bad_source.copy_source_if_match = Some(ETagCondition::ETag(ETag::Strong("wrong".into())));
    let err = gw.copy_object(copy_req(bad_source)).await.unwrap_err();
    assert_eq!(err.code(), &s3s::S3ErrorCode::PreconditionFailed);
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 2);

    let mut bad_dest = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("dst-copy.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    bad_dest.if_none_match = Some(ETagCondition::Any);
    let err = gw.copy_object(copy_req(bad_dest)).await.unwrap_err();
    assert_eq!(err.code(), &s3s::S3ErrorCode::PreconditionFailed);
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copy_falls_back_for_cross_bucket_self_copy_oversized_and_unavailable_cloning() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountingCloneStore::new(true, 16 * 1024 * 1024));
    let payload = b"fallback-copy-payload-bytes".to_vec();
    let src_meta = sample_meta(&payload);
    store.seed(DatasetId(1), "src.txt", &payload, &src_meta);
    let gw = build_gateway(store.clone(), dir.path());

    // 1. Cross-bucket copy (DatasetId(1) -> DatasetId(2)) falls back cleanly.
    let cross = CopyObjectInput::builder()
        .bucket("bucket-b".into())
        .key("cross.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    gw.copy_object(copy_req(cross)).await.unwrap();
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.get_range_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.put_calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.read_stored(DatasetId(2), "cross.txt").1, payload);

    // 2. Self-copy in the same bucket (metadata replace in place) falls back cleanly.
    let self_copy = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("src.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .metadata_directive(Some(MetadataDirective::from_static("REPLACE")))
        .content_type(Some("text/csv".into()))
        .build()
        .unwrap();
    gw.copy_object(copy_req(self_copy)).await.unwrap();
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.get_range_calls.load(Ordering::SeqCst), 2);
    assert_eq!(store.put_calls.load(Ordering::SeqCst), 2);
    let (self_info, self_bytes) = store.read_stored(DatasetId(1), "src.txt");
    assert_eq!(self_bytes, payload);
    assert_eq!(read_meta(&self_info).unwrap().content_type, "text/csv");

    // 3. Object larger than cloner.max_bytes() falls back cleanly.
    store.max_clone_bytes.store(4, Ordering::Relaxed);
    let oversized = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("oversized.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    gw.copy_object(copy_req(oversized)).await.unwrap();
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.get_range_calls.load(Ordering::SeqCst), 3);
    assert_eq!(store.put_calls.load(Ordering::SeqCst), 3);
    assert_eq!(store.read_stored(DatasetId(1), "oversized.txt").1, payload);

    // 4. Backend returning cloning() == None falls back cleanly.
    store
        .max_clone_bytes
        .store(16 * 1024 * 1024, Ordering::Relaxed);
    store.cloning_enabled.store(false, Ordering::Relaxed);
    let no_cloning = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("no-cloning.txt".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "src.txt".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    gw.copy_object(copy_req(no_cloning)).await.unwrap();
    assert_eq!(store.clone_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.get_range_calls.load(Ordering::SeqCst), 4);
    assert_eq!(store.put_calls.load(Ordering::SeqCst), 4);
    assert_eq!(store.read_stored(DatasetId(1), "no-cloning.txt").1, payload);
}

#[tokio::test]
async fn copy_object_rejects_control_separator_in_copy_source_before_routing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountingCloneStore::new(false, 1024));
    let gw = build_gateway(store, dir.path());

    for (src_bucket, src_key) in [
        ("bucket-a", "a\x1ebr\x1efoo"),
        ("bucket\x1ea", "src.txt"),
        ("bucket-a", "bad\0key"),
        ("bucket\0a", "src.txt"),
    ] {
        let input = CopyObjectInput::builder()
            .bucket("bucket-a".into())
            .key("dst.txt".into())
            .copy_source(CopySource::Bucket {
                bucket: src_bucket.into(),
                key: src_key.into(),
                version_id: None,
            })
            .build()
            .unwrap();
        let err = gw.copy_object(copy_req(input)).await.unwrap_err();
        assert_eq!(
            err.code(),
            &s3s::S3ErrorCode::InvalidArgument,
            "expected InvalidArgument for ({src_bucket:?}, {src_key:?})"
        );
    }
}

#[tokio::test]
async fn sse_kms_copy_allows_exact_plaintext_limit_and_rejects_above_limit() {
    struct StaticTestKms;
    #[async_trait::async_trait]
    impl crate::kms::SseKmsPort for StaticTestKms {
        async fn generate_data_key(
            &self,
            key_id: Option<&str>,
            _ctx: &BTreeMap<String, String>,
        ) -> Result<crate::kms::GeneratedDataKey> {
            Ok(crate::kms::GeneratedDataKey {
                key_id: key_id.unwrap_or("key-copy").to_owned(),
                plaintext: zeroize::Zeroizing::new(vec![0x5a; 32]),
                ciphertext_blob: vec![0xa5; 32],
            })
        }
        async fn decrypt(
            &self,
            _key_id: Option<&str>,
            _blob: &[u8],
            _ctx: &BTreeMap<String, String>,
        ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            Ok(zeroize::Zeroizing::new(vec![0x5a; 32]))
        }
    }

    let limit = (crate::kms::SSE_KMS_CHUNK_BYTES + 128) as u64;
    let store = Arc::new(CountingCloneStore::new(false, 1024));
    let mut cfg = Config::new(
        crate::test_support::in_memory_persistent_state(),
        crate::test_support::StaticBucketDirectory::new([("bucket-a", DatasetId(1))]),
    );
    cfg.security.credential_provider =
        Some(crate::test_support::AllowAllTestProvider::arc("ak", "sk"));
    cfg.security.sse_kms = Some(Arc::new(StaticTestKms));
    cfg.limits.max_object_bytes = limit;
    let gw = Gateway::new(store.clone(), cfg).unwrap();

    let spec = crate::kms::SseKmsRequestSpec {
        key_id: Some("key-copy".into()),
        context: BTreeMap::new(),
    };
    let exact_plain = vec![0x33u8; limit as usize];
    let (cipher, sse_meta) = crate::kms::encrypt_sse_kms_payload(
        &StaticTestKms,
        "bucket-a",
        "exact.bin",
        &spec,
        exact_plain.clone(),
    )
    .await
    .unwrap();
    assert!(cipher.len() as u64 > limit);
    let mut meta = sample_meta(&exact_plain);
    meta.sse_kms = Some(sse_meta);
    store.seed(DatasetId(1), "exact.bin", &cipher, &meta);

    let copy = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("copied.bin".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "exact.bin".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    gw.copy_object(copy_req(copy)).await.unwrap();
    let (dst_info, dst_cipher) = store.read_stored(DatasetId(1), "copied.bin");
    let dst_sse = read_meta(&dst_info).unwrap().sse_kms.unwrap();
    let decrypted = crate::kms::decrypt_sse_kms_payload(
        &StaticTestKms,
        "bucket-a",
        "copied.bin",
        &dst_sse,
        &dst_cipher,
    )
    .await
    .unwrap();
    assert_eq!(&*decrypted, &exact_plain);

    // Source whose plaintext exceeds max_object_bytes by 1 byte must be rejected.
    let over_plain = vec![0x44u8; (limit + 1) as usize];
    let mut over_meta = sample_meta(&over_plain);
    let (over_cipher, over_sse) = crate::kms::encrypt_sse_kms_payload(
        &StaticTestKms,
        "bucket-a",
        "over.bin",
        &spec,
        over_plain,
    )
    .await
    .unwrap();
    over_meta.sse_kms = Some(over_sse);
    store.seed(DatasetId(1), "over.bin", &over_cipher, &over_meta);
    let over_copy = CopyObjectInput::builder()
        .bucket("bucket-a".into())
        .key("over-dst.bin".into())
        .copy_source(CopySource::Bucket {
            bucket: "bucket-a".into(),
            key: "over.bin".into(),
            version_id: None,
        })
        .build()
        .unwrap();
    let err = gw.copy_object(copy_req(over_copy)).await.unwrap_err();
    assert_eq!(err.code(), &s3s::S3ErrorCode::EntityTooLarge);
}
