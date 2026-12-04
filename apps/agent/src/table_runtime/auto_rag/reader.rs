use crate::catalog::Catalog;
use contracts::{ObjectService, containers::Directory};
use model::{DatasetId, Error, Result};
use std::sync::Arc;

/// Abstracts object payload reads for `Put` CloudEvents whose bytes are not inline.
pub trait AutoRagObjectReader: Send + Sync {
    fn read_object(
        &self,
        bucket: &str,
        object_key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Vec<u8>>;
}

/// Reads S3 object bytes directly from `Catalog` + local `ObjectService` on `gamja-agent`.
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
}
