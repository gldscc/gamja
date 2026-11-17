use contracts::{BlobPort, NamespacePort};
use filesystem::model::{Kind, SetAttributes};
use model::{Error, Result};

use crate::{FileObjects, map_error};

pub(crate) fn validate_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 4096
        || key.split('/').any(|component| {
            component.is_empty()
                || component.len() > 255
                || matches!(component, "." | "..")
                || component.contains('\0')
        })
    {
        return Err(Error::InvalidArgument(
            "shared keys require nonempty POSIX components, each <=255 bytes, total <=4096",
        ));
    }
    Ok(())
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
                            Kind::Directory,
                            &SetAttributes {
                                mode: Some(0o755),
                                ..Default::default()
                            },
                            None,
                        ) {
                            Ok(inode) => inode,
                            Err(filesystem::model::Error::Exists) => self
                                .filesystem
                                .lookup(parent, component)
                                .map_err(map_error)?,
                            Err(error) => return Err(map_error(error)),
                        }
                    }
                    Err(error) => return Err(map_error(error)),
                };
                if self.filesystem.getattr(child).map_err(map_error)?.kind != Kind::Directory {
                    return Err(Error::Conflict(
                        "an intermediate shared key component is not a directory".to_owned(),
                    ));
                }
                parent = child;
            }
        }
        Ok((parent, name))
    }
}
