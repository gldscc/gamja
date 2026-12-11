use crate::catalog::Catalog;
use contracts::{ObjectService, containers::Directory, object_meta};
use model::{DatasetId, Error, Result};
use std::sync::Arc;

/// One key-ordered bucket entry returned by [`AutoRagObjectReader::list_objects`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRagListedObject {
    pub key: String,
    pub etag: String,
    pub content_type: Option<String>,
    pub size: u64,
}

/// Abstracts object payload reads and key-ordered bucket listing for Auto-RAG ingest,
/// resumable backfill, and reconciliation.
pub trait AutoRagObjectReader: Send + Sync {
    fn read_object(
        &self,
        bucket: &str,
        object_key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Vec<u8>>;

    /// List objects in `bucket` in lexicographical key order starting strictly after `after`.
    ///
    /// Returns `(objects, next_cursor)`. Default returns empty for minimal read-only test mocks.
    fn list_objects(
        &self,
        _bucket: &str,
        _prefix: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        Ok((Vec::new(), None))
    }
}

/// Reads and lists S3 objects directly from `Catalog` + local `ObjectService` on `gamja-agent`.
pub struct CatalogAutoRagObjectReader {
    catalog: Arc<Catalog>,
    objects: Arc<dyn ObjectService>,
}

impl CatalogAutoRagObjectReader {
    pub fn new(catalog: Arc<Catalog>, objects: Arc<dyn ObjectService>) -> Self {
        Self { catalog, objects }
    }
}

impl AutoRagObjectReader for CatalogAutoRagObjectReader {
    fn read_object(
        &self,
        bucket: &str,
        object_key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let dataset = match self.catalog.bucket(bucket) {
            Ok(ds) => ds,
            Err(Error::NotFound) => match dataset_hint {
                Some(ds) => ds,
                None => return Err(Error::NotFound),
            },
            Err(err) => return Err(err),
        };
        let info = self.objects.head_object(dataset, object_key)?;
        if info.size > max_bytes {
            return Err(Error::InvalidArgument(
                "object payload exceeds policy max_object_bytes".into(),
            ));
        }
        let len = usize::try_from(info.size)
            .map_err(|_| Error::InvalidArgument("object size exceeds usize".into()))?;
        let mut buf = Vec::with_capacity(len);
        if info.size > 0 {
            self.objects.get_range(&info, 0, info.size, &mut buf)?;
        }
        Ok(buf)
    }

    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        if limit == 0 {
            return Ok((Vec::new(), None));
        }
        let dataset = self.catalog.bucket(bucket)?;
        let page = self.objects.list_objects(dataset, prefix, after, limit)?;
        let mut out = Vec::with_capacity(page.objects.len());
        for info in page.objects {
            let meta = object_meta::decode_object(&info)?;
            let content_type = (!meta.content_type.is_empty()).then_some(meta.content_type);
            out.push(AutoRagListedObject {
                key: info.key,
                etag: meta.etag,
                content_type,
                size: info.size,
            });
        }
        Ok((out, page.next_cursor))
    }
}
