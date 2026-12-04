//! Bounded inode-owned properties: rename/hard links retain them; inode reclamation removes them.
use crate::{FileSystem, directory::common::*, format::*, model::*};
use contracts::files::{EntryCondition, FileAttributes, FileKind};
use contracts::{BlobPort, FileProperty, NamespacePort};
use kv::WriteTransaction;
use std::collections::BTreeMap;
pub(crate) fn encode(properties: &[FileProperty]) -> Result<Vec<u8>> {
    if properties.len() > 64 {
        return Err(Error::Resource);
    }
    let prop_count = u16::try_from(properties.len()).map_err(|_| Error::Resource)?;
    let mut out = vec![1];
    out.extend(prop_count.to_be_bytes());
    for p in properties {
        if p.name.is_empty()
            || p.name.len() > 255
            || p.namespace.len() > 2048
            || p.name.contains('\0')
            || p.namespace.contains('\0')
            || p.value.len() > 16 * 1024
        {
            return Err(Error::Invalid);
        }
        for value in [
            p.namespace.as_bytes(),
            p.name.as_bytes(),
            p.value.as_slice(),
        ] {
            let value_len = u32::try_from(value.len()).map_err(|_| Error::Invalid)?;
            out.extend(value_len.to_be_bytes());
            out.extend(value);
        }
    }
    if out.len() > 32 * 1024 {
        return Err(Error::Resource);
    }
    Ok(out)
}
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<FileProperty>> {
    if bytes.len() > 32 * 1024 || bytes.first() != Some(&1) || bytes.len() < 3 {
        return Err(corrupt("invalid property record"));
    }
    let mut cursor = ::model::binary::ByteCursor::new(&bytes[1..]);
    let count = cursor.read_u16_be()? as usize;
    if count > 64 {
        return Err(corrupt("property count exceeds64"));
    }
    fn take(cursor: &mut ::model::binary::ByteCursor<'_>) -> Result<Vec<u8>> {
        let n = cursor
            .read_u32_be()
            .map_err(|_| corrupt("short property length"))? as usize;
        Ok(cursor
            .read_slice(n)
            .map_err(|_| corrupt("short property value"))?
            .to_vec())
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let namespace = String::from_utf8(take(&mut cursor)?)
            .map_err(|_| corrupt("invalid property namespace"))?;
        let name =
            String::from_utf8(take(&mut cursor)?).map_err(|_| corrupt("invalid property name"))?;
        out.push(FileProperty {
            namespace,
            name,
            value: take(&mut cursor)?,
        });
    }
    if !cursor.is_empty() {
        return Err(corrupt("trailing property bytes"));
    }
    encode(&out)?;
    Ok(out)
}
pub(crate) fn copy_in(tx: &WriteTransaction, from: u64, to: u64) -> Result<()> {
    let value = tx
        .open_table(PROPERTIES)
        .map_err(backend)?
        .get(from)
        .map_err(backend)?
        .map(|v| v.value().to_vec());
    if let Some(bytes) = value {
        tx.open_table(PROPERTIES)
            .map_err(backend)?
            .insert(to, bytes.as_slice())
            .map_err(backend)?;
    } else {
        tx.open_table(PROPERTIES)
            .map_err(backend)?
            .remove(to)
            .map_err(backend)?;
    }
    Ok(())
}
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn file_properties(&self, inode: u64) -> Result<Vec<FileProperty>> {
        self.require_approval_healthy()?;
        let tx = self.database.begin_read().map_err(backend)?;
        let node = tx
            .open_table(NODES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?;
        if node.is_none() {
            return Err(Error::Stale);
        }
        match tx
            .open_table(PROPERTIES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
        {
            Some(v) => decode(v.value()),
            None => Ok(Vec::new()),
        }
    }
    pub fn patch_file_properties(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[(bool, FileProperty)],
    ) -> Result<FileAttributes> {
        if changes.len() > 64 {
            return Err(Error::Resource);
        }
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _namespace = self.locks.namespace.lock().map_err(|_| Error::Resource)?;
            let tx = self.begin_write()?;
            let inode = if parent == self.root() && name == "." {
                parent
            } else {
                entry(&tx, parent, name)?.ok_or(Error::NotFound)?.0
            };
            let mut node = node_in(&tx, inode)?;
            crate::object::check_condition(condition, Some(&node))?;
            let old = tx
                .open_table(PROPERTIES)
                .map_err(backend)?
                .get(inode)
                .map_err(backend)?
                .map(|v| v.value().to_vec());
            let mut props = BTreeMap::new();
            for p in old.map(|v| decode(&v)).transpose()?.unwrap_or_default() {
                props.insert((p.namespace.clone(), p.name.clone()), p);
            }
            for (set, p) in changes {
                if *set {
                    props.insert((p.namespace.clone(), p.name.clone()), p.clone());
                } else {
                    props.remove(&(p.namespace.clone(), p.name.clone()));
                }
            }
            let props = props.into_values().collect::<Vec<_>>();
            let bytes = encode(&props)?;
            if props.is_empty() {
                tx.open_table(PROPERTIES)
                    .map_err(backend)?
                    .remove(inode)
                    .map_err(backend)?;
            } else {
                tx.open_table(PROPERTIES)
                    .map_err(backend)?
                    .insert(inode, bytes.as_slice())
                    .map_err(backend)?;
            }
            node.touch(false)?;
            save_node(&tx, &node)?;
            tx.commit().map_err(uncertain)?;
            Ok(node.attrs)
        })
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn copy_directory_properties(&self, edit: TreeEdit<'_>) -> Result<FileAttributes> {
        let TreeEdit {
            source:
                TreeEntry {
                    parent: from,
                    name: source,
                    condition: sc,
                },
            target:
                TreeEntry {
                    parent: to,
                    name: target,
                    condition: tc,
                },
            epoch,
            ..
        } = edit;
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _ns = self.locks.namespace.lock().map_err(|_| Error::Resource)?;
            let tx = self.begin_write()?;
            if crate::trees::epoch_in(&tx)? != epoch {
                return Err(Error::Conflict);
            }
            let src = node_in(&tx, entry(&tx, from, source)?.ok_or(Error::NotFound)?.0)?;
            let mut dst = node_in(&tx, entry(&tx, to, target)?.ok_or(Error::NotFound)?.0)?;
            crate::object::check_condition(sc, Some(&src))?;
            crate::object::check_condition(tc, Some(&dst))?;
            if src.attrs.kind != FileKind::Directory || dst.attrs.kind != FileKind::Directory {
                return Err(Error::NotDirectory);
            }
            copy_in(&tx, src.attrs.inode, dst.attrs.inode)?;
            dst.touch(false)?;
            save_node(&tx, &dst)?;
            tx.commit().map_err(uncertain)?;
            Ok(dst.attrs)
        })
    }
}
