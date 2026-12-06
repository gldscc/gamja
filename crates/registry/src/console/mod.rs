//! Console handle: metadata requests share registry admission without creating an HTTP owner cycle.
mod detail;
use crate::{
    Config, PersistentState,
    manifest::{self, Record, Tag},
    server::{Gateway, State, init_state},
    storage, wire,
};
use contracts::{
    ObjectService, StateStore,
    registry::{Image, Manifest, Page, Registry},
};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Weak},
};

#[derive(Clone)]
enum ConsoleState {
    Strong(Arc<State>),
    Weak(Weak<State>),
}

#[derive(Clone)]
pub struct Console {
    state: ConsoleState,
}

impl Gateway {
    pub fn console(&self) -> Console {
        Console {
            state: ConsoleState::Weak(Arc::downgrade(&self.state)),
        }
    }
}

impl Console {
    /// Construct a standalone registry metadata/console handle backed by `objects` and `records`
    /// without starting an HTTP [`Gateway`] or requiring an HTTP [`Authorizer`](crate::Authorizer).
    pub fn new(
        objects: Arc<dyn ObjectService>,
        records: Arc<dyn StateStore>,
        config: Config,
    ) -> Result<Self> {
        let state = init_state(PersistentState::new(objects, records), config, None)?;
        Ok(Self {
            state: ConsoleState::Strong(state),
        })
    }

    fn work<T>(&self, bytes: usize, f: impl FnOnce(&State) -> wire::Result<T>) -> Result<T> {
        let state = match &self.state {
            ConsoleState::Strong(state) => Arc::clone(state),
            ConsoleState::Weak(state) => state.upgrade().ok_or(Error::NotFound)?,
        };
        if state.is_closed() {
            return Err(Error::ResourceExhausted("registry is draining".into()));
        }
        let _worker = state
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("registry workers busy".into()))?;
        let _memory = state
            .memory
            .clone()
            .try_acquire_many_owned(bytes as u32)
            .map_err(|_| Error::ResourceExhausted("registry memory busy".into()))?;
        let _external = state
            .config
            .memory_reserve
            .as_ref()
            .map(|r| r(bytes))
            .transpose()?;
        f(&state).map_err(Error::from)
    }
}
fn bounds(after: Option<&str>, limit: usize) -> Result<()> {
    if !(1..=64).contains(&limit) || after.is_some_and(|s| s.len() > 1024) {
        return Err(Error::InvalidArgument("invalid registry page".into()));
    }
    Ok(())
}
fn image(reference: String, r: Record, raw: &[u8]) -> wire::Result<Image> {
    wire::digest(&r.digest)?;
    if r.media.len() > 256 {
        return Err(wire::Error::new(500, "UNKNOWN", "invalid media type"));
    }
    Ok(Image {
        reference,
        digest: r.digest,
        revision: manifest::revision(raw),
        media_type: r.media,
        manifest_bytes: r.size,
    })
}
fn load_batch_values(
    state: &State,
    keys: &[String],
) -> wire::Result<Vec<Option<contracts::StateValue>>> {
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let values = state.records.load_batch(&key_refs)?;
    if values.len() != keys.len() {
        return Err(wire::Error::new(
            500,
            "UNKNOWN",
            "registry state batch size mismatch",
        ));
    }
    Ok(values)
}

fn load_manifest_page(state: &State, keys: &[String], items: &mut Vec<Image>) -> wire::Result<()> {
    for raw in load_batch_values(state, keys)?.into_iter().flatten() {
        let (record, raw) = storage::decode::<Record>(raw)?;
        items.push(image(record.digest.clone(), record, &raw)?);
    }
    Ok(())
}

fn load_tag_page(
    state: &State,
    repo: &str,
    keys: &[String],
    items: &mut Vec<Image>,
) -> wire::Result<()> {
    let tag_values = load_batch_values(state, keys)?;
    let mut parsed = Vec::with_capacity(tag_values.len());
    let mut seen_manifests = HashSet::new();
    let mut manifest_keys = Vec::new();
    for raw in tag_values.into_iter().flatten() {
        let (tag, raw) = storage::decode::<Tag>(raw)?;
        wire::digest(&tag.digest)?;
        if !wire::tag(&tag.name) {
            return Err(wire::Error::new(500, "UNKNOWN", "invalid tag"));
        }
        let mkey = manifest::mkey(repo, &tag.digest);
        if seen_manifests.insert(mkey.clone()) {
            manifest_keys.push(mkey.clone());
        }
        parsed.push((tag, raw, mkey));
    }
    if manifest_keys.is_empty() {
        return Ok(());
    }
    let manifest_values = load_batch_values(state, &manifest_keys)?;
    let mut records_by_key = HashMap::with_capacity(manifest_keys.len());
    for (mkey, entry) in manifest_keys.into_iter().zip(manifest_values) {
        if let Some(raw) = entry
            && let Ok((record, _)) = storage::decode::<Record>(raw)
        {
            records_by_key.insert(mkey, record);
        }
    }
    for (tag, raw, mkey) in parsed {
        if let Some(record) = records_by_key.get(&mkey)
            && record.incarnation == tag.incarnation
        {
            items.push(image(tag.name, record.clone(), &raw)?);
        }
    }
    Ok(())
}

impl Registry for Console {
    fn repositories(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        bounds(after, limit)?;
        if prefix.len() > 255
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        {
            return Err(Error::InvalidArgument("invalid repository prefix".into()));
        }
        self.work(64 * 1024, |state| {
            if let Some(after) = after {
                wire::repository(after)?;
            }
            let cursor = after.map(|s| format!("repo/{}", model::hex::encode(s.as_bytes())));
            let start = format!("repo/{}", model::hex::encode(prefix.as_bytes()));
            let page = state.records.list(&start, cursor.as_deref(), limit)?;
            let mut items = Vec::with_capacity(page.keys.len());
            if !page.keys.is_empty() {
                for entry in load_batch_values(state, &page.keys)? {
                    let raw = entry.ok_or_else(|| {
                        wire::Error::new(500, "UNKNOWN", "repository marker missing")
                    })?;
                    if raw.len() > 255 {
                        return Err(wire::Error::new(
                            500,
                            "UNKNOWN",
                            "invalid repository marker",
                        ));
                    }
                    let name = std::str::from_utf8(&raw)
                        .map_err(|_| wire::Error::new(500, "UNKNOWN", "invalid repository name"))?;
                    wire::repository(name)?;
                    items.push(name.into());
                }
            }
            let next_cursor = page.next_cursor.and_then(|_| items.last().cloned());
            Ok(Page { items, next_cursor })
        })
    }
    fn images(
        &self,
        repo: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>> {
        bounds(after, limit)?;
        self.work(128 * 1024, |state| {
            wire::repository(repo)?;
            if !storage::repo_exists(state, repo)? {
                return Err(wire::Error::new(404, "NAME_UNKNOWN", "repository unknown"));
            }
            let prefix = if manifests {
                format!("m/{}/", model::hex::encode(repo.as_bytes()))
            } else {
                manifest::tprefix(repo)
            };
            if let Some(last) = after
                && !last.starts_with(&prefix)
            {
                return Err(wire::Error::new(400, "UNKNOWN", "invalid registry cursor"));
            }
            let mut cursor = after.map(str::to_owned);
            let mut items = Vec::new();
            let mut more = false;
            let mut scanned = 0;
            while items.len() < limit && scanned < 256 {
                let page = state.records.list(
                    &prefix,
                    cursor.as_deref(),
                    (limit - items.len()).max(1).min(256 - scanned),
                )?;
                if page.keys.is_empty() {
                    more = false;
                    break;
                }
                cursor = page.keys.last().cloned();
                scanned += page.keys.len();
                if manifests {
                    load_manifest_page(state, &page.keys, &mut items)?;
                } else {
                    load_tag_page(state, repo, &page.keys, &mut items)?;
                }
                more = page.next_cursor.is_some();
                if !more {
                    break;
                }
            }
            Ok(Page {
                items,
                next_cursor: if more { cursor } else { None },
            })
        })
    }
    fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest> {
        self.work(2 * 1024 * 1024, |state| {
            detail::read(state, repo, reference)
        })
    }
    fn create_repository(&self, repo: &str) -> Result<()> {
        self.work(4096, |state| {
            wire::repository(repo)?;
            let key = format!("repo/{}", model::hex::encode(repo.as_bytes()));
            state.records.apply(&[contracts::StateMutation {
                key,
                condition: contracts::StateCondition::Missing,
                value: Some(repo.as_bytes().to_vec()),
            }])?;
            Ok(())
        })
    }
    fn delete(&self, repo: &str, reference: &str, revision: &str) -> Result<()> {
        self.work(8192, |state| {
            wire::repository(repo)?;
            if revision.len() != 64 {
                return Err(wire::Error::new(
                    400,
                    "UNKNOWN",
                    "expected registry revision required",
                ));
            }
            manifest::remove(state, repo, reference, Some(revision))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{StateCondition, StateMutation, StatePage, StateValue};
    use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage};
    use parking_lot::Mutex;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};

    struct EmptyObjects;
    impl ObjectService for EmptyObjects {
        fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
    }

    #[derive(Default)]
    struct MemRecords(Mutex<BTreeMap<String, Vec<u8>>>);
    impl StateStore for MemRecords {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            Ok(self.0.lock().get(key).cloned().map(StateValue::from))
        }
        fn save(&self, key: &str, value: &[u8]) -> Result<()> {
            self.0.lock().insert(key.to_owned(), value.to_vec());
            Ok(())
        }
        fn remove(&self, key: &str) -> Result<()> {
            self.0.lock().remove(key);
            Ok(())
        }
        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            let guard = self.0.lock();
            let mut keys = Vec::new();
            for key in guard.keys() {
                if key.starts_with(prefix) && after.is_none_or(|cursor| key.as_str() > cursor) {
                    keys.push(key.clone());
                    if keys.len() == limit {
                        break;
                    }
                }
            }
            let next_cursor = if keys.len() == limit {
                keys.last().cloned()
            } else {
                None
            };
            Ok(StatePage { keys, next_cursor })
        }
        fn apply(&self, mutations: &[StateMutation]) -> Result<()> {
            let mut guard = self.0.lock();
            for mutation in mutations {
                let exists = guard.contains_key(&mutation.key);
                match mutation.condition {
                    StateCondition::Missing if exists => {
                        return Err(Error::Conflict("key exists".into()));
                    }
                    StateCondition::Revision(rev)
                        if guard
                            .get(&mutation.key)
                            .is_none_or(|cur| model::ChunkId::from_bytes(cur) != rev) =>
                    {
                        return Err(Error::Conflict("revision mismatch".into()));
                    }
                    _ => {}
                }
                match &mutation.value {
                    Some(value) => {
                        guard.insert(mutation.key.clone(), value.clone());
                    }
                    None => {
                        guard.remove(&mutation.key);
                    }
                }
            }
            Ok(())
        }
    }

    #[test]
    fn standalone_console_operates_without_gateway() {
        let console = Console::new(
            Arc::new(EmptyObjects),
            Arc::new(MemRecords::default()),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();
        console.create_repository("team/app").unwrap();
        let page = console.repositories("", None, 10).unwrap();
        assert_eq!(page.items, vec!["team/app".to_owned()]);
    }

    #[derive(Default)]
    struct CountingRecords {
        inner: MemRecords,
        load_keys: Mutex<Vec<String>>,
        batch_calls: Mutex<Vec<Vec<String>>>,
    }

    impl CountingRecords {
        fn reset_counts(&self) {
            self.load_keys.lock().clear();
            self.batch_calls.lock().clear();
        }
    }

    impl StateStore for CountingRecords {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            self.load_keys.lock().push(key.to_owned());
            self.inner.load(key)
        }
        fn load_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
            self.batch_calls
                .lock()
                .push(keys.iter().map(|k| (*k).to_owned()).collect());
            let mut out = Vec::with_capacity(keys.len());
            for key in keys {
                out.push(self.inner.load(key)?);
            }
            Ok(out)
        }
        fn save(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.save(key, value)
        }
        fn remove(&self, key: &str) -> Result<()> {
            self.inner.remove(key)
        }
        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            self.inner.list(prefix, after, limit)
        }
        fn apply(&self, mutations: &[StateMutation]) -> Result<()> {
            self.inner.apply(mutations)
        }
    }

    fn seed_manifest_record(
        records: &dyn StateStore,
        repo: &str,
        digest: &str,
        inc: &str,
    ) -> Vec<u8> {
        let record = Record {
            digest: digest.to_owned(),
            key: format!(
                "r/{}/manifests/{}",
                model::hex::encode(repo.as_bytes()),
                &digest[7..]
            ),
            media: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            size: 512,
            incarnation: inc.to_owned(),
            subject: None,
            artifact_type: None,
            annotations: BTreeMap::new(),
        };
        let bytes = serde_json::to_vec(&record).unwrap();
        records.save(&manifest::mkey(repo, digest), &bytes).unwrap();
        bytes
    }

    fn seed_tag_record(
        records: &dyn StateStore,
        repo: &str,
        tag_name: &str,
        digest: &str,
        inc: &str,
    ) -> Vec<u8> {
        let tag = Tag {
            digest: digest.to_owned(),
            incarnation: inc.to_owned(),
            name: tag_name.to_owned(),
        };
        let bytes = serde_json::to_vec(&tag).unwrap();
        records
            .save(&manifest::tkey(repo, tag_name), &bytes)
            .unwrap();
        bytes
    }

    #[test]
    fn repositories_and_images_use_load_batch_with_zero_entry_loads() {
        let records = Arc::new(CountingRecords::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            records.clone(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();

        let expected_repos: Vec<String> = (0..20).map(|i| format!("team/repo-{i:02}")).collect();
        for repo in &expected_repos {
            console.create_repository(repo).unwrap();
        }

        // 1. repositories() with 20 repos: 1 load_batch call of 20 keys, 0 single-key loads.
        records.reset_counts();
        let repo_page = console.repositories("", None, 20).unwrap();
        assert_eq!(repo_page.items, expected_repos);
        assert!(records.load_keys.lock().is_empty());
        assert_eq!(records.batch_calls.lock().len(), 1);
        assert_eq!(records.batch_calls.lock()[0].len(), 20);

        // 2. images() for 20 tags pointing to 10 distinct manifests (2 tags per manifest).
        let repo = "team/repo-00";
        let mut expected_digests = Vec::new();
        let mut expected_tag_revs = Vec::new();
        let mut expected_manifest_revs = Vec::new();
        for m in 0..10usize {
            let digest = format!("sha256:{m:064x}");
            let mraw = seed_manifest_record(records.as_ref(), repo, &digest, "inc-1");
            expected_manifest_revs.push((digest.clone(), manifest::revision(&mraw)));
            expected_digests.push(digest);
        }
        for i in 0..20usize {
            let tag_name = format!("v{i:02}");
            let digest = &expected_digests[i % 10];
            let traw = seed_tag_record(records.as_ref(), repo, &tag_name, digest, "inc-1");
            expected_tag_revs.push((tag_name, digest.clone(), manifest::revision(&traw)));
        }

        records.reset_counts();
        let tag_page = console.images(repo, false, None, 20).unwrap();
        assert_eq!(tag_page.items.len(), 20);
        for (item, (exp_tag, exp_digest, exp_rev)) in
            tag_page.items.iter().zip(expected_tag_revs.iter())
        {
            assert_eq!(&item.reference, exp_tag);
            assert_eq!(&item.digest, exp_digest);
            assert_eq!(&item.revision, exp_rev);
            assert_eq!(item.manifest_bytes, 512);
        }
        // Only the repo existence check may call single-key load; 0 list entries call load().
        let single_loads = records.load_keys.lock().clone();
        assert!(
            single_loads.iter().all(|k| k.starts_with("repo/")),
            "unexpected single-key load for list entries: {single_loads:?}"
        );
        // Exactly 2 load_batch calls: 20 tag keys + 10 distinct manifest keys.
        let batches = records.batch_calls.lock().clone();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), 20);
        assert_eq!(batches[1].len(), 10);

        // 3. images() for manifests == true: 1 load_batch call of 10 keys, 0 entry loads.
        records.reset_counts();
        let manifest_page = console.images(repo, true, None, 20).unwrap();
        assert_eq!(manifest_page.items.len(), 10);
        for (item, (exp_digest, exp_rev)) in manifest_page
            .items
            .iter()
            .zip(expected_manifest_revs.iter())
        {
            assert_eq!(&item.reference, exp_digest);
            assert_eq!(&item.digest, exp_digest);
            assert_eq!(&item.revision, exp_rev);
        }
        let manifest_single_loads = records.load_keys.lock().clone();
        assert!(
            manifest_single_loads.iter().all(|k| k.starts_with("repo/")),
            "unexpected single-key load for manifest list entries: {manifest_single_loads:?}"
        );
        let manifest_batches = records.batch_calls.lock().clone();
        assert_eq!(manifest_batches.len(), 1);
        assert_eq!(manifest_batches[0].len(), 10);
    }

    #[test]
    fn console_batch_handles_empty_pages_missing_manifests_and_stale_incarnations() {
        let records = Arc::new(CountingRecords::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            records.clone(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();

        // Empty repository list does not issue load_batch.
        records.reset_counts();
        let empty_repos = console.repositories("", None, 10).unwrap();
        assert!(empty_repos.items.is_empty());
        assert!(empty_repos.next_cursor.is_none());
        assert!(records.batch_calls.lock().is_empty());

        console.create_repository("team/edge").unwrap();
        // Empty images page does not issue load_batch.
        records.reset_counts();
        let empty_tags = console.images("team/edge", false, None, 10).unwrap();
        assert!(empty_tags.items.is_empty());
        assert!(empty_tags.next_cursor.is_none());
        assert!(records.batch_calls.lock().is_empty());

        // Mix of valid tag, stale-incarnation tag, and dangling (missing manifest) tag.
        let d_valid = format!("sha256:{:064x}", 1);
        let d_missing = format!("sha256:{:064x}", 2);
        seed_manifest_record(records.as_ref(), "team/edge", &d_valid, "inc-live");
        seed_tag_record(
            records.as_ref(),
            "team/edge",
            "a-valid",
            &d_valid,
            "inc-live",
        );
        seed_tag_record(
            records.as_ref(),
            "team/edge",
            "b-stale",
            &d_valid,
            "inc-old",
        );
        seed_tag_record(
            records.as_ref(),
            "team/edge",
            "c-dangling",
            &d_missing,
            "inc-1",
        );

        records.reset_counts();
        let page = console.images("team/edge", false, None, 10).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].reference, "a-valid");
        assert_eq!(page.items[0].digest, d_valid);
        assert!(
            records
                .load_keys
                .lock()
                .iter()
                .all(|k| k.starts_with("repo/"))
        );
        assert_eq!(records.batch_calls.lock().len(), 2);
    }
}
