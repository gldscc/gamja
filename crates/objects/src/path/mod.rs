use contracts::files::{FileKind, FileSetAttributes};
use contracts::{BlobPort, NamespacePort, validation::validate_posix_object_key};

use model::{Error, Result};

use crate::{FileObjects, object_error};

pub(crate) fn validate_key(key: &str) -> Result<()> {
    validate_posix_object_key(key)
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FileObjects<M, B> {
    pub(crate) fn resolve_parent<'a>(&self, key: &'a str, create: bool) -> Result<(u64, &'a str)> {
        validate_key(key)?;
        let (parent_path, name) = key.rsplit_once('/').unwrap_or(("", key));
        let mut parent = self.filesystem.root();
        if !parent_path.is_empty() {
            for component in parent_path.split('/') {
                let child = match self.filesystem.lookup(parent, component) {
                    Ok(inode) => inode,
                    Err(filesystem::model::Error::NotFound) if create => {
                        match self.filesystem.create_node(
                            parent,
                            component,
                            FileKind::Directory,
                            &FileSetAttributes {
                                mode: Some(0o755),
                                ..Default::default()
                            },
                            None,
                        ) {
                            Ok(inode) => inode,
                            Err(filesystem::model::Error::Exists) => self
                                .filesystem
                                .lookup(parent, component)
                                .map_err(object_error)?,
                            Err(error) => return Err(object_error(error)),
                        }
                    }
                    Err(error) => return Err(object_error(error)),
                };
                if self.filesystem.getattr(child).map_err(object_error)?.kind != FileKind::Directory
                {
                    return Err(Error::Conflict(
                        "an intermediate shared key component is not a directory"
                            .to_owned()
                            .into(),
                    ));
                }
                parent = child;
            }
        }
        Ok((parent, name))
    }
}
