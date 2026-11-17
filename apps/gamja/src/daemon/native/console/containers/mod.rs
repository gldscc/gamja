//! Dynamic bindings reuse the existing data adapters under container admission.
use super::super::catalog::Catalog;
use auth::user::{
    Catalog as UserCatalog, Page,
    storage::{Directory, MoveOutcome, Node, Share, Storage},
};
use contracts::{
    ObjectService,
    containers::{Directory as ContainerDirectory, Kind},
};
use model::{DatasetId, Error, Result};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};
pub(crate) struct Dynamic {
    pub catalog: Arc<Catalog>,
    pub kind: Kind,
    pub objects: Arc<dyn ObjectService>,
    pub host: String,
    pub port: Arc<AtomicU16>,
    pub read_only: bool,
}
impl Dynamic {
    fn with<T>(&self, share: &str, f: impl FnOnce(&dyn Storage) -> Result<T>) -> Result<T> {
        let c = if self.kind == Kind::Share {
            self.catalog.share(share)?
        } else {
            self.catalog
                .containers(Kind::Bucket)?
                .into_iter()
                .find(|c| c.name == share)
                .ok_or(Error::NotFound)?
        };
        let _lease = self.catalog.enter(DatasetId(c.dataset))?;
        let current = if self.kind == Kind::Share {
            self.catalog.share(share)?
        } else {
            self.catalog
                .containers(Kind::Bucket)?
                .into_iter()
                .find(|c| c.name == share)
                .ok_or(Error::NotFound)?
        };
        if c.dataset != current.dataset {
            return Err(Error::Conflict("container changed".into()));
        }
        if self.kind == Kind::Share {
            f(&super::files::Native {
                files: self.catalog.filesystem(&c)?,
                share: Share {
                    id: c.id,
                    name: c.name.clone(),
                    host: self.host.clone(),
                    port: self.port.load(Ordering::Acquire),
                    read_only: c.read_only || self.read_only,
                    export_path: if c.slot == 0 {
                        "/".into()
                    } else {
                        format!("/{}", c.name)
                    },
                },
                port: self.port.clone(),
            })
        } else {
            f(&super::objects::Native {
                objects: self.objects.clone(),
                buckets: self
                    .catalog
                    .containers(Kind::Bucket)?
                    .into_iter()
                    .map(|c| (c.name, c.dataset))
                    .collect(),
                shared_dataset: self.catalog.legacy_dataset(),
            })
        }
    }
    fn writable_path(&self, share: &str, path: &str) -> Result<()> {
        let dataset = if self.kind == Kind::Share {
            self.catalog.share(share)?.dataset
        } else {
            self.catalog.bucket(share)?.0
        };
        if Some(dataset) == self.catalog.legacy_dataset()
            && self.catalog.reserved(path.split('/').next().unwrap_or(""))
        {
            return Err(Error::Conflict("path is an NFS share mountpoint".into()));
        }
        Ok(())
    }
}
impl Storage for Dynamic {
    fn tree_epoch(&self, s: &str) -> Result<u64> {
        self.with(s, |f| f.tree_epoch(s))
    }
    fn copy_collection(
        &self,
        edit: auth::user::storage::Collection<'_>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.with(edit.share, |f| {
            self.writable_path(edit.share, edit.target)?;
            f.copy_collection(edit, cancel)
        })
    }
    fn move_collection(
        &self,
        edit: auth::user::storage::Collection<'_>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.with(edit.share, |f| {
            self.writable_path(edit.share, edit.source)?;
            self.writable_path(edit.share, edit.target)?;
            f.move_collection(edit, cancel)
        })
    }
    fn properties(&self, s: &str, p: &str) -> Result<Vec<contracts::FileProperty>> {
        self.with(s, |f| f.properties(s, p))
    }
    fn patch_properties(
        &self,
        s: &str,
        p: &str,
        v: &str,
        changes: &[(bool, contracts::FileProperty)],
    ) -> Result<Node> {
        self.with(s, |f| {
            self.writable_path(s, p)?;
            f.patch_properties(s, p, v, changes)
        })
    }
    fn copy_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.with(s, |f| {
            self.writable_path(s, to)?;
            f.copy_conditional(s, p, v, to, target, cancel)
        })
    }
    fn move_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.with(s, |f| {
            self.writable_path(s, p)?;
            self.writable_path(s, to)?;
            f.move_conditional(s, p, v, to, target, cancel)
        })
    }
    fn bind(&self, share: &str) -> Result<auth::user::storage::Binding> {
        let c = self.catalog.share(share)?;
        let lease = self.catalog.enter(DatasetId(c.dataset))?;
        if self.catalog.share(share)?.dataset != c.dataset {
            return Err(Error::Conflict("share changed".into()));
        }
        Ok(auth::user::storage::Binding {
            id: c.dataset.to_string(),
            lease: Arc::from(lease),
        })
    }
    fn open_read(
        &self,
        share: &str,
        path: &str,
        version: &str,
    ) -> Result<Box<dyn auth::user::storage::Reader>> {
        self.with(share, |f| f.open_read(share, path, version))
    }
    fn shares(&self) -> Vec<Share> {
        self.catalog
            .containers(self.kind)
            .unwrap_or_default()
            .into_iter()
            .map(|c| Share {
                id: c.id,
                name: c.name.clone(),
                host: self.host.clone(),
                port: self.port.load(Ordering::Acquire),
                read_only: c.read_only || self.read_only,
                export_path: if c.slot == 0 {
                    "/".into()
                } else {
                    format!("/{}", c.name)
                },
            })
            .collect()
    }
    fn supports_mkdir(&self, s: &str) -> bool {
        self.with(s, |f| Ok(f.supports_mkdir(s))).unwrap_or(false)
    }
    fn list(&self, s: &str, p: &str, a: Option<&str>, l: usize) -> Result<Directory> {
        self.with(s, |f| f.list(s, p, a, l))
    }
    fn stat(&self, s: &str, p: &str) -> Result<Node> {
        self.with(s, |f| f.stat(s, p))
    }
    fn download(&self, s: &str, p: &str, v: &str, w: &mut dyn Write) -> Result<()> {
        self.with(s, |f| f.download(s, p, v, w))
    }
    fn upload(&self, s: &str, p: &str, r: &mut dyn Read) -> Result<Node> {
        self.upload_typed(s, p, r, "application/octet-stream")
    }
    fn upload_typed(&self, s: &str, p: &str, r: &mut dyn Read, t: &str) -> Result<Node> {
        self.with(s, |f| {
            self.writable_path(s, p)?;
            f.upload_typed(s, p, r, t)
        })
    }
    fn replace(&self, s: &str, p: &str, v: &str, r: &mut dyn Read, t: &str) -> Result<Node> {
        self.with(s, |f| {
            self.writable_path(s, p)?;
            f.replace(s, p, v, r, t)
        })
    }
    fn mkdir(&self, s: &str, p: &str) -> Result<()> {
        self.with(s, |f| {
            self.writable_path(s, p)?;
            f.mkdir(s, p)
        })
    }
    fn delete(&self, s: &str, p: &str, v: &str) -> Result<()> {
        self.with(s, |f| {
            self.writable_path(s, p)?;
            f.delete(s, p, v)
        })
    }
    fn copy(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.with(to, |_| {
            self.writable_path(to, target)?;
            self.with(s, |f| f.copy(s, p, v, to, target, cancel))
        })
    }
    fn move_item(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.with(to, |_| {
            self.writable_path(to, target)?;
            self.with(s, |f| {
                self.writable_path(s, p)?;
                f.move_item(s, p, v, to, target, cancel)
            })
        })
    }
}
impl UserCatalog for Dynamic {
    fn buckets(&self) -> Vec<String> {
        self.catalog
            .containers(Kind::Bucket)
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.name)
            .collect()
    }
    fn list(&self, bucket: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page> {
        self.with(bucket, |_| {
            let c = super::user::Native {
                objects: self.objects.clone(),
                buckets: self
                    .catalog
                    .containers(Kind::Bucket)?
                    .into_iter()
                    .map(|c| (c.name, c.dataset))
                    .collect(),
            };
            c.list(bucket, prefix, after, limit)
        })
    }
}
