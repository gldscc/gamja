//! Bounded inode-owned properties: rename/hard links retain them; inode reclamation removes them.
use crate::{FileSystem, directory::common::*, format::*, model::*};
use contracts::{BlobPort, FileProperty, NamespacePort};
use kv::{Durability, WriteTransaction};
use std::collections::BTreeMap;
pub(crate) fn encode(properties: &[FileProperty]) -> Result<Vec<u8>> {
    if properties.len() > 64 {
        return Err(Error::Resource);
    }
    let mut out = vec![1];
    out.extend((properties.len() as u16).to_be_bytes());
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
            out.extend((value.len() as u32).to_be_bytes());
            out.extend(value);
        }
    }
    if out.len() > 32 * 1024 {
        return Err(Error::Resource);
    }
    Ok(out)
}
pub(crate) fn decode(mut bytes: &[u8]) -> Result<Vec<FileProperty>> {
    if bytes.len() > 32 * 1024 || bytes.first() != Some(&1) || bytes.len() < 3 {
        return Err(corrupt("invalid property record"));
    }
    let count = u16::from_be_bytes(bytes[1..3].try_into().unwrap()) as usize;
    bytes = &bytes[3..];
    if count > 64 {
        return Err(corrupt("property count exceeds64"));
    }
    fn take(bytes: &mut &[u8]) -> Result<Vec<u8>> {
        if bytes.len() < 4 {
            return Err(corrupt("short property length"));
        }
        let n = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        *bytes = &bytes[4..];
        if n > bytes.len() {
            return Err(corrupt("short property value"));
        }
        let out = bytes[..n].to_vec();
        *bytes = &bytes[n..];
        Ok(out)
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let namespace = String::from_utf8(take(&mut bytes)?)
            .map_err(|_| corrupt("invalid property namespace"))?;
        let name =
            String::from_utf8(take(&mut bytes)?).map_err(|_| corrupt("invalid property name"))?;
        out.push(FileProperty {
            namespace,
            name,
            value: take(&mut bytes)?,
        });
    }
    if !bytes.is_empty() {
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
    pub(crate) fn ensure_properties(&self) -> Result<()> {
        {
            let tx = self.database.begin_read().map_err(backend)?;
            if tx
                .open_table(SYSTEM)
                .map_err(backend)?
                .get("properties_version")
                .map_err(backend)?
                .map(|v| v.value())
                == Some(1)
            {
                return Ok(());
            }
        }
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        tx.open_table(PROPERTIES).map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .insert("properties_version", 1)
            .map_err(backend)?;
        tx.commit().map_err(uncertain)
    }
    pub fn file_properties(&self, inode: u64) -> Result<Vec<FileProperty>> {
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
    ) -> Result<Attributes> {
        if changes.len() > 64 {
            return Err(Error::Resource);
        }
        let _namespace = self.namespace.lock().map_err(|_| Error::Resource)?;
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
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
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn copy_directory_properties(&self, edit: TreeEdit<'_>) -> Result<Attributes> {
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
        let _ns = self.namespace.lock().map_err(|_| Error::Resource)?;
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        if crate::trees::epoch_in(&tx)? != epoch {
            return Err(Error::Conflict);
        }
        let src = node_in(&tx, entry(&tx, from, source)?.ok_or(Error::NotFound)?.0)?;
        let mut dst = node_in(&tx, entry(&tx, to, target)?.ok_or(Error::NotFound)?.0)?;
        crate::object::check_condition(sc, Some(&src))?;
        crate::object::check_condition(tc, Some(&dst))?;
        if src.attrs.kind != Kind::Directory || dst.attrs.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        copy_in(&tx, src.attrs.inode, dst.attrs.inode)?;
        dst.touch(false)?;
        save_node(&tx, &dst)?;
        tx.commit().map_err(uncertain)?;
        Ok(dst.attrs)
    }
}
