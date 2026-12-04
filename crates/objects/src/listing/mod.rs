use std::collections::BTreeSet;

use contracts::files::FileKind;
use contracts::{BlobPort, MAX_OBJECT_BATCH, NamespacePort, ObjectService};
use model::{Error, ObjectPage, Result};

use crate::{FileObjects, object_error};

mod native;

struct Frame {
    inode: u64,
    cookie: u64,
    path_len: usize,
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static>
    FileObjects<M, B>
{
    pub(crate) fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        if limit == 0
            || limit > MAX_OBJECT_BATCH
            || prefix.len() > 4096
            || prefix.contains('\0')
            || after.is_some_and(|after| after.len() > 4096)
        {
            return Err(Error::InvalidArgument(
                "invalid shared object list bounds".into(),
            ));
        }
        if let Some(page) = self.list_native(prefix, after, limit)? {
            return Ok(page);
        }
        // Baseline: stream the tree and keep only the smallest requested candidates.
        // A plain directory DFS is not key-sorted: `a-` must precede directory `a/x`.
        let candidate_limit = limit + 1;
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        let mut path = String::new();
        let mut stack = vec![Frame {
            inode: self.filesystem.root(),
            cookie: 0,
            path_len: 0,
        }];
        while let Some(frame) = stack.last_mut() {
            path.truncate(frame.path_len);
            let page = self
                .filesystem
                .readdir(frame.inode, frame.cookie, 1)
                .map_err(object_error)?;
            let Some(entry) = page.entries.into_iter().next() else {
                stack.pop();
                continue;
            };
            if entry.cookie <= frame.cookie {
                return Err(Error::Corruption(
                    "non-progressing filesystem directory cookie"
                        .to_owned()
                        .into(),
                ));
            }
            frame.cookie = entry.cookie;
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(&entry.name);
            if path.len() > 4096 {
                continue;
            }
            let attributes = match self.filesystem.getattr(entry.inode) {
                Ok(attributes) => attributes,
                Err(filesystem::model::Error::NotFound | filesystem::model::Error::Stale) => {
                    continue;
                }
                Err(error) => return Err(object_error(error)),
            };
            if attributes.kind == FileKind::Directory {
                if path.starts_with(prefix)
                    || prefix
                        .strip_prefix(path.as_str())
                        .is_some_and(|suffix| suffix.starts_with('/'))
                {
                    stack.push(Frame {
                        inode: entry.inode,
                        cookie: 0,
                        path_len: path.len(),
                    });
                }
            } else if attributes.kind == FileKind::File
                && path.starts_with(prefix)
                && after.is_none_or(|after| path.as_str() > after)
                && (candidates.len() < candidate_limit
                    || candidates
                        .last()
                        .is_some_and(|last| path.as_str() < last.as_str()))
            {
                candidates.insert(path.clone());
                if candidates.len() > candidate_limit {
                    candidates.pop_last();
                }
            }
        }
        let more = candidates.len() > limit;
        if more {
            candidates.pop_last();
        }
        let mut objects = Vec::with_capacity(limit);
        for key in candidates {
            match self.head_object(self.dataset, &key) {
                Ok(object) => objects.push(object),
                Err(Error::NotFound | Error::Conflict(_)) => {
                    return Err(Error::Conflict(
                        "namespace changed while listing objects".into(),
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        let next_cursor = if more {
            objects.last().map(|object| object.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
}
