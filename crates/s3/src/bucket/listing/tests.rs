use std::{
    collections::BTreeMap,
    io::{Read, Write},
    ops::Bound,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use contracts::{MAX_OBJECT_BATCH, ObjectService, object_meta::ObjectMeta};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt, Result as ModelResult,
};
use parking_lot::Mutex;
use s3s::{S3Request, dto::*};

use super::{jump_cursor_past_prefix, list};
use crate::{Config, Gateway, object::encode_meta};

#[derive(Default)]
struct CountingListStore {
    objects: Mutex<BTreeMap<(u64, String), ObjectInfo>>,
    list_calls: AtomicUsize,
    observed_limits: Mutex<Vec<usize>>,
}

impl CountingListStore {
    fn seed(&self, dataset: DatasetId, keys: impl IntoIterator<Item = String>) {
        let meta = encode_meta(&ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: "00000000000000000000000000000000".into(),
            content_type: "application/octet-stream".into(),
            content_encoding: None,
            metadata: Default::default(),
            modified: 1_700_000_000,
            sse_kms: None,
            checksums: Default::default(),
        })
        .unwrap();
        let mut map = self.objects.lock();
        for (idx, key) in keys.into_iter().enumerate() {
            let info = ObjectInfo::from_blob(
                CommittedObject {
                    dataset_id: dataset,
                    key: key.clone(),
                    generation: 1,
                    receipt: PreparedReceipt {
                        dataset_id: dataset,
                        operation_id: OperationId(idx as u128 + 1),
                        content_hash: ChunkId::from_bytes(key.as_bytes()),
                        logical_bytes: key.len() as u64,
                    },
                },
                meta.clone(),
            )
            .unwrap();
            map.insert((dataset.0, key), info);
        }
    }

    fn calls(&self) -> usize {
        self.list_calls.load(Ordering::SeqCst)
    }

    fn reset_calls(&self) {
        self.list_calls.store(0, Ordering::SeqCst);
        self.observed_limits.lock().clear();
    }

    fn observed_limits(&self) -> Vec<usize> {
        self.observed_limits.lock().clone()
    }
}

impl ObjectService for CountingListStore {
    fn head_object(&self, dataset: DatasetId, key: &str) -> ModelResult<ObjectInfo> {
        self.objects
            .lock()
            .get(&(dataset.0, key.to_owned()))
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> ModelResult<model::PutOutcome> {
        Err(Error::NotFound)
    }

    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> ModelResult<()> {
        Err(Error::NotFound)
    }

    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> ModelResult<()> {
        Err(Error::NotFound)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> ModelResult<ObjectPage> {
        if limit == 0
            || limit > MAX_OBJECT_BATCH
            || prefix.len() > 4096
            || after.is_some_and(|cursor| cursor.len() > 4096)
        {
            return Err(Error::InvalidArgument("invalid list bounds".into()));
        }
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.observed_limits.lock().push(limit);

        let map = self.objects.lock();
        let lower_bound = match after {
            Some(cursor) if cursor >= prefix => Bound::Excluded((dataset.0, cursor.to_owned())),
            _ => Bound::Included((dataset.0, prefix.to_owned())),
        };
        let mut objects = Vec::with_capacity(limit + 1);
        for ((ds, key), info) in map.range((lower_bound, Bound::Unbounded)) {
            if *ds != dataset.0 || !key.starts_with(prefix) {
                break;
            }
            if after.is_some_and(|cursor| key.as_str() <= cursor) {
                continue;
            }
            objects.push(info.clone());
            if objects.len() > limit {
                break;
            }
        }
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

    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> ModelResult<()> {
        Err(Error::NotFound)
    }
}

fn build_gateway(store: Arc<CountingListStore>, _dir: &std::path::Path) -> Gateway {
    let mut cfg = Config::new(
        crate::test_support::in_memory_persistent_state(),
        crate::test_support::StaticBucketDirectory::new([("bucket-a", DatasetId(1))]),
    );
    cfg.security.credential_provider =
        Some(crate::test_support::AllowAllTestProvider::arc("ak", "sk"));
    Gateway::new(store, cfg).unwrap()
}

fn list_req(input: ListObjectsV2Input) -> S3Request<ListObjectsV2Input> {
    let mut req = S3Request {
        input,
        method: http::Method::GET,
        uri: http::Uri::from_static("/bucket-a?list-type=2"),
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

fn prefix_names(output: &ListObjectsV2Output) -> Vec<String> {
    output
        .common_prefixes
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|cp| cp.prefix.clone())
        .collect()
}

fn content_keys(output: &ListObjectsV2Output) -> Vec<String> {
    output
        .contents
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|obj| obj.key.clone())
        .collect()
}

#[test]
fn jump_cursor_ordering_invariants() {
    let jumped = jump_cursor_past_prefix("logs/");
    assert!(jumped.as_str() > "logs/");
    assert!(jumped.as_str() > "logs/0000.txt");
    assert!(jumped.as_str() > "logs/zzzz.txt");
    assert!(jumped.as_str() > "logs/\u{10FFFE}");
    assert!(jumped.as_str() < "logs0/");
    assert!(jumped.as_str() < "logs0/edge.txt");
    assert!(jumped.as_str() < "media/a.txt");

    let dash = jump_cursor_past_prefix("a-");
    assert!(dash.as_str() > "a-zzz");
    assert!(dash.as_str() < "a/");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delimiter_listing_jumps_over_2500_object_folder_and_preserves_sibling_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountingListStore::default());
    let mut keys: Vec<String> = (0..2500)
        .map(|i| format!("logs/entry-{i:04}.txt"))
        .collect();
    keys.push("logs0/edge.txt".into());
    keys.push("media/a.txt".into());
    store.seed(DatasetId(1), keys);
    let gw = build_gateway(Arc::clone(&store), dir.path());

    let res = list(
        &gw,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;

    assert_eq!(prefix_names(&res), vec!["logs/", "logs0/", "media/"]);
    assert!(content_keys(&res).is_empty());
    assert_eq!(res.is_truncated, Some(false));
    assert_eq!(res.next_continuation_token, None);
    assert_eq!(res.max_keys, Some(1000));
    assert_eq!(res.key_count, Some(3));
    assert!(
        store.calls() <= 6,
        "expected <= 6 backend list_objects calls, got {}",
        store.calls()
    );
    assert!(
        store
            .observed_limits()
            .into_iter()
            .all(|batch| (1..=MAX_OBJECT_BATCH).contains(&batch))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delimiter_listing_handles_pathological_max_scalar_keys_via_skip_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountingListStore::default());
    let mut keys: Vec<String> = (0..200).map(|i| format!("logs/{i:04}.txt")).collect();
    keys.push("logs/\u{10FFFF}a".into());
    keys.push("logs/\u{10FFFF}b".into());
    keys.push("logs0/edge.txt".into());
    keys.push("onlymax/\u{10FFFF}1".into());
    keys.push("onlymax/\u{10FFFF}2".into());
    keys.push("tail.txt".into());
    store.seed(DatasetId(1), keys);
    let gw = build_gateway(Arc::clone(&store), dir.path());

    let res = list(
        &gw,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;

    assert_eq!(prefix_names(&res), vec!["logs/", "logs0/", "onlymax/"]);
    assert_eq!(content_keys(&res), vec!["tail.txt"]);
    assert_eq!(res.is_truncated, Some(false));
    assert_eq!(res.next_continuation_token, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flat_listing_honors_standard_max_keys_500_and_1000() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountingListStore::default());
    let keys: Vec<String> = (0..600).map(|i| format!("obj-{i:04}.txt")).collect();
    store.seed(DatasetId(1), keys.clone());
    let gw = build_gateway(Arc::clone(&store), dir.path());

    let page1 = list(
        &gw,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            max_keys: Some(500),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;

    assert_eq!(content_keys(&page1), keys[..500]);
    assert_eq!(page1.max_keys, Some(500));
    assert_eq!(page1.key_count, Some(500));
    assert_eq!(page1.is_truncated, Some(true));
    assert!(
        store
            .observed_limits()
            .into_iter()
            .all(|batch| (1..=MAX_OBJECT_BATCH).contains(&batch))
    );
    let token = page1
        .next_continuation_token
        .expect("page 1 must return continuation token");

    let page2 = list(
        &gw,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            max_keys: Some(500),
            continuation_token: Some(token),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;

    assert_eq!(content_keys(&page2), keys[500..]);
    assert_eq!(page2.max_keys, Some(500));
    assert_eq!(page2.key_count, Some(100));
    assert_eq!(page2.is_truncated, Some(false));
    assert_eq!(page2.next_continuation_token, None);

    // Seed up to 1000 objects and confirm default max-keys=1000 returns all in 1 page.
    let more_keys: Vec<String> = (600..1000).map(|i| format!("obj-{i:04}.txt")).collect();
    store.seed(DatasetId(1), more_keys);
    let full = list(
        &gw,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;
    assert_eq!(content_keys(&full).len(), 1000);
    assert_eq!(full.max_keys, Some(1000));
    assert_eq!(full.key_count, Some(1000));
    assert_eq!(full.is_truncated, Some(false));
    assert_eq!(full.next_continuation_token, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limit_one_common_prefix_truncation_and_continuation_boundaries() {
    // 1. Small folder with NO subsequent sibling keys -> must NOT falsely truncate.
    let dir1 = tempfile::tempdir().unwrap();
    let store1 = Arc::new(CountingListStore::default());
    store1.seed(DatasetId(1), ["logs/a".into(), "logs/b".into()]);
    let gw1 = build_gateway(Arc::clone(&store1), dir1.path());
    let small = list(
        &gw1,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            max_keys: Some(1),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;
    assert_eq!(prefix_names(&small), vec!["logs/"]);
    assert_eq!(small.is_truncated, Some(false));
    assert_eq!(small.next_continuation_token, None);
    assert_eq!(store1.calls(), 1);

    // 2. Large 2,500-object folder with NO subsequent sibling keys -> must NOT falsely truncate.
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Arc::new(CountingListStore::default());
    store2.seed(
        DatasetId(1),
        (0..2500).map(|i| format!("logs/entry-{i:04}.txt")),
    );
    let gw2 = build_gateway(Arc::clone(&store2), dir2.path());
    let large_only = list(
        &gw2,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            max_keys: Some(1),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;
    assert_eq!(prefix_names(&large_only), vec!["logs/"]);
    assert_eq!(large_only.is_truncated, Some(false));
    assert_eq!(large_only.next_continuation_token, None);
    assert!(
        store2.calls() <= 2,
        "expected <= 2 calls for single large folder, got {}",
        store2.calls()
    );

    // 3. Large 2,500-object folder WITH sibling prefix + trailing object -> exact 3 pages.
    let dir3 = tempfile::tempdir().unwrap();
    let store3 = Arc::new(CountingListStore::default());
    let mut keys: Vec<String> = (0..2500)
        .map(|i| format!("logs/entry-{i:04}.txt"))
        .collect();
    keys.push("logs0/edge.txt".into());
    keys.push("z.txt".into());
    store3.seed(DatasetId(1), keys);
    let gw3 = build_gateway(Arc::clone(&store3), dir3.path());

    let p1 = list(
        &gw3,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            max_keys: Some(1),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;
    assert_eq!(prefix_names(&p1), vec!["logs/"]);
    assert_eq!(p1.is_truncated, Some(true));
    assert!(store3.calls() <= 2);
    let tok1 = p1.next_continuation_token.expect("p1 token");

    store3.reset_calls();
    let p2 = list(
        &gw3,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            max_keys: Some(1),
            continuation_token: Some(tok1),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;
    assert_eq!(prefix_names(&p2), vec!["logs0/"]);
    assert_eq!(p2.is_truncated, Some(true));
    assert_eq!(store3.calls(), 1);
    let tok2 = p2.next_continuation_token.expect("p2 token");

    store3.reset_calls();
    let p3 = list(
        &gw3,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            max_keys: Some(1),
            continuation_token: Some(tok2),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;
    assert!(prefix_names(&p3).is_empty());
    assert_eq!(content_keys(&p3), vec!["z.txt"]);
    assert_eq!(p3.is_truncated, Some(false));
    assert_eq!(p3.next_continuation_token, None);
    assert_eq!(store3.calls(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_after_inside_large_folder_jumps_past_suppressed_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountingListStore::default());
    let mut keys: Vec<String> = (0..2500)
        .map(|i| format!("logs/entry-{i:04}.txt"))
        .collect();
    keys.push("media/a.txt".into());
    store.seed(DatasetId(1), keys);
    let gw = build_gateway(Arc::clone(&store), dir.path());

    let res = list(
        &gw,
        list_req(ListObjectsV2Input {
            bucket: "bucket-a".into(),
            delimiter: Some("/".into()),
            start_after: Some("logs/".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .output;

    assert_eq!(prefix_names(&res), vec!["media/"]);
    assert_eq!(res.is_truncated, Some(false));
    assert!(
        store.calls() <= 3,
        "expected <= 3 calls when jumping past start_after folder, got {}",
        store.calls()
    );
}
