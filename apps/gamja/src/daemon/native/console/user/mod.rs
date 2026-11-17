//! Reuses exactly the S3 bucket bindings, including the explicitly shared NFS namespace.
use auth::user::{Catalog, Entry, Page};
use contracts::ObjectService;
use model::{DatasetId, Error, Result};
use std::{collections::BTreeMap, sync::Arc};
pub(super) struct Native {
    pub objects: Arc<dyn ObjectService>,
    pub buckets: BTreeMap<String, u64>,
}
impl Catalog for Native {
    fn buckets(&self) -> Vec<String> {
        self.buckets.keys().cloned().collect()
    }
    fn list(&self, bucket: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page> {
        let dataset = *self.buckets.get(bucket).ok_or(Error::NotFound)?;
        let page = self
            .objects
            .list_objects(DatasetId(dataset), prefix, after, limit)?;
        Ok(Page {
            objects: page
                .objects
                .into_iter()
                .map(|o| Entry {
                    key: o.key,
                    size: o.size,
                    modified_unix_seconds: o.modified_unix_seconds,
                    version: Some(o.version.to_string()),
                    content_hash: o.content_hash.map(|h| super::super::control::hex(&h.0)),
                })
                .collect(),
            next_cursor: page.next_cursor,
        })
    }
}
