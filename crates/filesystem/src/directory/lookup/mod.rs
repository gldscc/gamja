use crate::{FileSystem, format::*, model::*};
use contracts::{BlobPort, NamespacePort};

pub(crate) fn decode_named_entry(key: &[u8], value: &[u8]) -> Result<DirectoryEntry> {
    if !(9..=263).contains(&key.len()) || value.len() != 16 {
        return Err(corrupt("invalid directory entry"));
    }
    let name = std::str::from_utf8(&key[8..])
        .map_err(|_| corrupt("invalid directory name"))?
        .to_owned();
    Ok(DirectoryEntry {
        inode: u64::from_be_bytes(value[..8].try_into().unwrap()),
        cookie: u64::from_be_bytes(value[8..].try_into().unwrap()),
        name,
    })
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn readdir_names(
        &self,
        inode: u64,
        after: Option<&str>,
        limit: usize,
    ) -> Result<DirectoryPage> {
        self.require_approval_healthy()?;
        if limit == 0 || limit > 128 || after.is_some_and(|s| s.len() > 255 || s.contains('/')) {
            return Err(Error::Invalid);
        }
        if self.node(inode)?.attrs.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(ENTRIES).map_err(backend)?;
        let mut start = inode.to_be_bytes().to_vec();
        if let Some(after) = after {
            start.extend(after.as_bytes());
        }
        let lower = if after.is_some() {
            std::ops::Bound::Excluded(start.as_slice())
        } else {
            std::ops::Bound::Included(start.as_slice())
        };
        let mut entries = Vec::with_capacity(limit + 1);
        for row in table
            .range::<&[u8]>((lower, std::ops::Bound::Unbounded))
            .map_err(backend)?
        {
            let (k, v) = row.map_err(backend)?;
            if !k.value().starts_with(&inode.to_be_bytes()) {
                break;
            }
            entries.push(decode_named_entry(k.value(), v.value())?);
            if entries.len() > limit {
                break;
            }
        }
        let eof = entries.len() <= limit;
        if !eof {
            entries.pop();
        }
        Ok(DirectoryPage { entries, eof })
    }
    pub fn lookup(&self, parent: u64, name: &str) -> Result<u64> {
        self.require_approval_healthy()?;
        let tx = self.database.begin_read().map_err(backend)?;
        self.lookup_at(&tx, parent, name)
    }
    pub(crate) fn lookup_at(
        &self,
        tx: &kv::ReadTransaction,
        parent: u64,
        name: &str,
    ) -> Result<u64> {
        let node = self.node_at(tx, parent)?;
        if node.attrs.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        if name == "." {
            return Ok(parent);
        }
        if name == ".." {
            return Ok(node.parent);
        }
        let key = name_key(parent, name)?;
        let table = tx.open_table(ENTRIES).map_err(backend)?;
        let value = table
            .get(key.as_slice())
            .map_err(backend)?
            .ok_or(Error::NotFound)?;
        let b = value.value();
        if b.len() != 16 {
            return Err(corrupt("invalid directory entry"));
        }
        Ok(u64::from_be_bytes(b[..8].try_into().unwrap()))
    }
    pub fn readdir(&self, inode: u64, after: u64, limit: usize) -> Result<DirectoryPage> {
        self.require_approval_healthy()?;
        if limit == 0 || limit > 128 {
            return Err(Error::Invalid);
        }
        if self.node(inode)?.attrs.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(COOKIES).map_err(backend)?;
        let start = block_key(inode, after);
        let mut entries = Vec::with_capacity(limit + 1);
        for row in table
            .range::<&[u8]>((
                std::ops::Bound::Excluded(start.as_slice()),
                std::ops::Bound::Unbounded,
            ))
            .map_err(backend)?
        {
            let (k, v) = row.map_err(backend)?;
            let b = k.value();
            if !b.starts_with(&inode.to_be_bytes()) {
                break;
            }
            if b.len() != 16 || v.value().len() < 9 || v.value().len() > 263 {
                return Err(corrupt("invalid directory cookie"));
            }
            let cookie = u64::from_be_bytes(b[8..].try_into().unwrap());
            let data = v.value();
            let child = u64::from_be_bytes(data[..8].try_into().unwrap());
            let name = std::str::from_utf8(&data[8..])
                .map_err(|_| corrupt("invalid directory name"))?
                .to_owned();
            entries.push(DirectoryEntry {
                cookie,
                name,
                inode: child,
            });
            if entries.len() > limit {
                break;
            }
        }
        let eof = entries.len() <= limit;
        if !eof {
            entries.pop();
        }
        Ok(DirectoryPage { entries, eof })
    }
}
