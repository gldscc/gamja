use crate::{Result, backend, encoding};
use std::{path::Path, sync::Arc};

pub struct Database {
    pub(crate) inner: Backend,
}
pub(crate) enum Backend {
    File(redb::Database),
    Raw {
        store: Arc<volume::Store>,
        namespace: Vec<u8>,
    },
}
pub struct Builder {
    inner: redb::Builder,
}
impl Database {
    pub fn is_native(&self) -> bool {
        matches!(self.inner, Backend::Raw { .. })
    }
    pub fn raw_store(&self) -> Option<Arc<volume::Store>> {
        match &self.inner {
            Backend::Raw { store, .. } => Some(store.clone()),
            Backend::File(_) => None,
        }
    }
    pub fn builder() -> Builder {
        Builder {
            inner: redb::Database::builder(),
        }
    }
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        Self::builder().create(path)
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::builder().open(path)
    }
    pub fn raw(store: Arc<volume::Store>, namespace: &[u8]) -> Result<Self> {
        Ok(Self {
            inner: Backend::Raw {
                store,
                namespace: encoding::namespace(namespace)?,
            },
        })
    }
}
impl Builder {
    pub fn set_cache_size(&mut self, bytes: usize) -> &mut Self {
        self.inner.set_cache_size(bytes);
        self
    }
    pub fn create(&self, path: impl AsRef<Path>) -> Result<Database> {
        Ok(Database {
            inner: Backend::File(self.inner.create(path).map_err(backend)?),
        })
    }
    pub fn open(&self, path: impl AsRef<Path>) -> Result<Database> {
        Ok(Database {
            inner: Backend::File(self.inner.open(path).map_err(backend)?),
        })
    }
    pub fn create_with_backend(&self, backend: impl redb::StorageBackend) -> Result<Database> {
        Ok(Database {
            inner: Backend::File(
                self.inner
                    .create_with_backend(backend)
                    .map_err(crate::backend)?,
            ),
        })
    }
}
