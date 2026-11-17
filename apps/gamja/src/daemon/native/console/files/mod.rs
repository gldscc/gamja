//! The existing NFS inode tree, exposed through the console's explicit file-share port.
use auth::user::storage::{Directory, Node, Share, Storage, validate_path};
use filesystem::model::{Attributes, EntryCondition, Kind, SetAttributes};
use model::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    io::{Read, Write},
    sync::Arc,
};
pub(super) struct Native {
    pub files: Arc<pool::Files>,
    pub share: Share,
    pub port: Arc<std::sync::atomic::AtomicU16>,
}
fn map(e: filesystem::model::Error) -> Error {
    use filesystem::model::Error as E;
    match e {
        E::NotFound | E::Stale => Error::NotFound,
        E::Exists | E::Conflict => {
            Error::Conflict("file or directory changed or already exists".into())
        }
        E::Invalid | E::NotDirectory | E::IsDirectory => {
            Error::InvalidArgument("invalid file operation")
        }
        E::Permission => Error::Unauthorized,
        E::NotEmpty => Error::Conflict("directory is not empty".into()),
        E::Storage(e) => e,
        e => Error::Backend(Box::new(e)),
    }
}
impl Native {
    fn check(&self, share: &str) -> Result<()> {
        if share != self.share.id {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    fn resolve(&self, path: &str) -> Result<u64> {
        validate_path(path)?;
        let mut inode = self.files.root();
        if !path.is_empty() {
            for name in path.split('/') {
                if self.files.getattr(inode).map_err(map)?.kind != Kind::Directory {
                    return Err(Error::InvalidArgument("symlinks are not traversed"));
                }
                inode = self.files.lookup(inode, name).map_err(map)?;
            }
        }
        Ok(inode)
    }
    fn parent(&self, path: &str) -> Result<(u64, String)> {
        validate_path(path)?;
        if path.is_empty() {
            return Err(Error::InvalidArgument("root cannot be replaced"));
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        Ok((self.resolve(parent)?, name.into()))
    }
    fn writable(&self) -> Result<()> {
        if self.share.read_only {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
fn node(name: String, a: Attributes) -> Node {
    Node {
        name,
        kind: match a.kind {
            Kind::File => "file",
            Kind::Directory => "directory",
            Kind::Symlink => "symlink",
        }
        .into(),
        size: a.size,
        modified_unix_seconds: a.mtime.seconds,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        version: format!("{}:{}:{}", a.inode, a.generation, a.change),
    }
}
impl Storage for Native {
    fn tree_epoch(&self, share: &str) -> Result<u64> {
        self.check(share)?;
        self.files.live_epoch().map_err(map)
    }
    fn copy_collection(
        &self,
        edit: auth::user::storage::Collection<'_>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.check(edit.share)?;
        self.writable()?;
        let source = self.version(edit.source, edit.source_version)?;
        let condition = match edit.target_version {
            Some(v) => {
                let a = self.version(edit.target, v)?;
                EntryCondition::Version {
                    inode: a.inode,
                    generation: a.generation,
                    change: a.change,
                }
            }
            None => EntryCondition::Missing,
        };
        let (from, name) = self.parent(edit.source)?;
        let (to, target) = self.parent(edit.target)?;
        let request = filesystem::model::TreeEdit {
            source: filesystem::model::TreeEntry {
                parent: from,
                name: &name,
                condition: EntryCondition::Version {
                    inode: source.inode,
                    generation: source.generation,
                    change: source.change,
                },
            },
            target: filesystem::model::TreeEntry {
                parent: to,
                name: &target,
                condition,
            },
            epoch: edit.epoch,
            recursive: edit.recursive,
        };
        let attrs = if !edit.recursive && edit.target_version.is_some() {
            self.files.copy_directory_properties(request).map_err(map)?
        } else {
            self.files.copy_tree(request, cancel).map_err(map)?
        };
        Ok(node(target, attrs))
    }
    fn move_collection(
        &self,
        edit: auth::user::storage::Collection<'_>,
        cancel: &AtomicBool,
    ) -> Result<auth::user::storage::MoveOutcome> {
        self.check(edit.share)?;
        self.writable()?;
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Conflict("move cancelled".into()));
        }
        let source = self.version(edit.source, edit.source_version)?;
        let condition = match edit.target_version {
            Some(v) => {
                let a = self.version(edit.target, v)?;
                EntryCondition::Version {
                    inode: a.inode,
                    generation: a.generation,
                    change: a.change,
                }
            }
            None => EntryCondition::Missing,
        };
        let (from, name) = self.parent(edit.source)?;
        let (to, target) = self.parent(edit.target)?;
        self.files
            .rename_tree_condition(filesystem::model::TreeEdit {
                source: filesystem::model::TreeEntry {
                    parent: from,
                    name: &name,
                    condition: EntryCondition::Version {
                        inode: source.inode,
                        generation: source.generation,
                        change: source.change,
                    },
                },
                target: filesystem::model::TreeEntry {
                    parent: to,
                    name: &target,
                    condition,
                },
                epoch: edit.epoch,
                recursive: true,
            })
            .map_err(map)?;
        Ok(auth::user::storage::MoveOutcome {
            source_removed: true,
        })
    }
    fn properties(&self, share: &str, path: &str) -> Result<Vec<contracts::FileProperty>> {
        self.check(share)?;
        self.files.file_properties(self.resolve(path)?).map_err(map)
    }
    fn patch_properties(
        &self,
        share: &str,
        path: &str,
        version: &str,
        changes: &[(bool, contracts::FileProperty)],
    ) -> Result<Node> {
        self.check(share)?;
        self.writable()?;
        let a = self.version(path, version)?;
        let (parent, name) = if path.is_empty() {
            (self.files.root(), ".".to_owned())
        } else {
            self.parent(path)?
        };
        let attrs = self
            .files
            .patch_file_properties(
                parent,
                &name,
                EntryCondition::Version {
                    inode: a.inode,
                    generation: a.generation,
                    change: a.change,
                },
                changes,
            )
            .map_err(map)?;
        Ok(node(name, attrs))
    }
    fn copy_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.check(share)?;
        self.writable()?;
        let attrs = self.version(path, version)?;
        if attrs.kind != Kind::File {
            return Err(Error::InvalidArgument("only regular files can be copied"));
        }
        let condition = match target_version {
            Some(v) => {
                let a = self.version(target, v)?;
                EntryCondition::Version {
                    inode: a.inode,
                    generation: a.generation,
                    change: a.change,
                }
            }
            None => EntryCondition::Missing,
        };
        let properties = self.files.file_properties(attrs.inode).map_err(map)?;
        let (parent, name) = self.parent(target)?;
        let (_, metadata) = self
            .files
            .metadata_for_version(attrs.inode, attrs.generation, attrs.change)
            .map_err(map)?;
        let mut input = VersionReader {
            cancel,
            files: self.files.as_ref(),
            attributes: attrs,
            offset: 0,
        };
        let (attrs, _) = self
            .files
            .replace_object_properties(parent, &name, &mut input, condition, &metadata, &properties)
            .map_err(map)?;
        Ok(node(name, attrs))
    }
    fn move_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<auth::user::storage::MoveOutcome> {
        self.check(share)?;
        self.writable()?;
        if cancel.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("move canceled".into()));
        }
        let a = self.version(path, version)?;
        let condition = match target_version {
            Some(v) => {
                let t = self.version(target, v)?;
                EntryCondition::Version {
                    inode: t.inode,
                    generation: t.generation,
                    change: t.change,
                }
            }
            None => EntryCondition::Missing,
        };
        let (from, name) = self.parent(path)?;
        let (to, new_name) = self.parent(target)?;
        self.files
            .rename_condition(
                from,
                &name,
                to,
                &new_name,
                EntryCondition::Version {
                    inode: a.inode,
                    generation: a.generation,
                    change: a.change,
                },
                condition,
            )
            .map_err(map)?;
        Ok(auth::user::storage::MoveOutcome {
            source_removed: true,
        })
    }
    fn open_read(
        &self,
        share: &str,
        path: &str,
        version: &str,
    ) -> Result<Box<dyn auth::user::storage::Reader>> {
        self.check(share)?;
        let a = self.version(path, version)?;
        if a.kind != Kind::File {
            return Err(Error::InvalidArgument("only regular files can be read"));
        }
        self.files.open_inode(a.inode).map_err(map)?;
        Ok(Box::new(PinnedReader {
            files: self.files.clone(),
            attributes: a,
        }))
    }
    fn shares(&self) -> Vec<Share> {
        let mut share = self.share.clone();
        share.port = self.port.load(std::sync::atomic::Ordering::Acquire);
        vec![share]
    }
    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Directory> {
        self.check(share)?;
        let inode = self.resolve(path)?;
        let before = self.files.getattr(inode).map_err(map)?;
        let page = self.files.readdir_names(inode, after, limit).map_err(map)?;
        let next_cursor = if page.eof {
            None
        } else {
            page.entries.last().map(|e| e.name.clone())
        };
        let entries = page
            .entries
            .into_iter()
            .map(|e| Ok(node(e.name, self.files.getattr(e.inode).map_err(map)?)))
            .collect::<Result<_>>()?;
        let after = self.files.getattr(inode).map_err(map)?;
        if before.change != after.change {
            return Err(Error::Conflict("directory changed while listing".into()));
        }
        Ok(Directory {
            version: node(String::new(), before).version,
            entries,
            next_cursor,
        })
    }
    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        self.check(share)?;
        let inode = self.resolve(path)?;
        Ok(node(
            path.rsplit('/').next().unwrap_or("").into(),
            self.files.getattr(inode).map_err(map)?,
        ))
    }
    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.check(share)?;
        let inode = self.resolve(path)?;
        let attributes = self.files.getattr(inode).map_err(map)?;
        if attributes.kind != Kind::File
            || node(String::new(), attributes.clone()).version != version
        {
            return Err(Error::Conflict("file changed before download".into()));
        }
        self.files.open_inode(inode).map_err(map)?;
        let result = (|| {
            let mut buffer = vec![0; 64 * 1024];
            let mut offset = 0;
            while offset < attributes.size {
                let count = (attributes.size - offset).min(buffer.len() as u64) as usize;
                let n = self
                    .files
                    .read_version(
                        inode,
                        attributes.generation,
                        attributes.change,
                        offset,
                        &mut buffer[..count],
                    )
                    .map_err(map)?;
                if n == 0 {
                    return Err(Error::Conflict("file changed while downloading".into()));
                }
                output.write_all(&buffer[..n])?;
                offset += n as u64;
            }
            Ok(())
        })();
        let closed = self.files.close_inode(inode).map_err(map);
        result.and(closed)
    }
    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        self.upload_typed(share, path, input, "application/octet-stream")
    }
    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let attributes = s3::object::console_upload_metadata(content_type)?;
        self.check(share)?;
        self.writable()?;
        let (parent, name) = self.parent(path)?;
        match self.files.lookup(parent, &name) {
            Ok(_) => return Err(Error::Conflict("file already exists".into())),
            Err(filesystem::model::Error::NotFound) => {}
            Err(e) => return Err(map(e)),
        }
        let (a, _) = self
            .files
            .replace_object(parent, &name, input, EntryCondition::Missing, &attributes)
            .map_err(map)?;
        Ok(node(name, a))
    }
    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        self.check(share)?;
        self.writable()?;
        let attrs = self.version(path, version)?;
        let (parent, name) = self.parent(path)?;
        let metadata = s3::object::console_upload_metadata(content_type)?;
        let (attrs, _) = self
            .files
            .replace_object(
                parent,
                &name,
                input,
                EntryCondition::Version {
                    inode: attrs.inode,
                    generation: attrs.generation,
                    change: attrs.change,
                },
                &metadata,
            )
            .map_err(map)?;
        Ok(node(name, attrs))
    }
    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        self.check(share)?;
        self.writable()?;
        let attrs = self.version(path, version)?;
        let (parent, name) = self.parent(path)?;
        self.files
            .remove_object(
                parent,
                &name,
                EntryCondition::Version {
                    inode: attrs.inode,
                    generation: attrs.generation,
                    change: attrs.change,
                },
            )
            .map_err(map)
    }
    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.check(target_share)?;
        self.copy_conditional(share, path, version, target, None, cancel)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<auth::user::storage::MoveOutcome> {
        self.check(target_share)?;
        self.move_conditional(share, path, version, target, None, cancel)
    }
    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        self.check(share)?;
        self.writable()?;
        let (parent, name) = self.parent(path)?;
        let attrs = self.files.getattr(parent).map_err(map)?;
        self.files
            .create_node(
                parent,
                &name,
                Kind::Directory,
                &SetAttributes {
                    mode: Some(0o755),
                    uid: Some(attrs.uid),
                    gid: Some(attrs.gid),
                    ..Default::default()
                },
                None,
            )
            .map_err(map)?;
        Ok(())
    }
}

struct VersionReader<'a> {
    cancel: &'a AtomicBool,
    files: &'a pool::Files,
    attributes: Attributes,
    offset: u64,
}
impl Read for VersionReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "copy canceled",
            ));
        }
        let n = self
            .files
            .read_version(
                self.attributes.inode,
                self.attributes.generation,
                self.attributes.change,
                self.offset,
                out,
            )
            .map_err(std::io::Error::other)?;
        self.offset += n as u64;
        Ok(n)
    }
}
impl Native {
    fn version(&self, path: &str, expected: &str) -> Result<Attributes> {
        let inode = self.resolve(path)?;
        let attrs = self.files.getattr(inode).map_err(map)?;
        if node(String::new(), attrs.clone()).version != expected {
            return Err(Error::Conflict("file changed".into()));
        }
        Ok(attrs)
    }
}

struct PinnedReader {
    files: Arc<pool::Files>,
    attributes: Attributes,
}
impl auth::user::storage::Reader for PinnedReader {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize> {
        let a = &self.attributes;
        if offset > a.size {
            return Err(Error::InvalidArgument("range outside file"));
        }
        let count = output.len().min((a.size - offset) as usize);
        self.files
            .read_version(
                a.inode,
                a.generation,
                a.change,
                offset,
                &mut output[..count],
            )
            .map_err(map)
    }
}
impl Drop for PinnedReader {
    fn drop(&mut self) {
        let _ = self.files.close_inode(self.attributes.inode);
    }
}

#[cfg(test)]
mod tests;
