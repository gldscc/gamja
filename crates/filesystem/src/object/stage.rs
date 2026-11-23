use crate::{FileSystem, directory::common::save_node, format::*, model::*};
use ::model::{ChunkId, validate_application_metadata};
use contracts::{BlobPort, NamespacePort};
use kv::Durability;
use std::{
    io::Read,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Permit<'a>(&'a AtomicUsize);
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn is_stage(&self, inode: u64) -> Result<bool> {
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(STAGES).map_err(backend)?;
        Ok(table.get(inode).map_err(backend)?.is_some())
    }

    fn begin_stage(&self) -> Result<u64> {
        let mut tx = self.begin_write()?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        Self::admit_intent(&tx)?;
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .len()
            .map_err(backend)?
            >= 4096
        {
            return Err(Error::Resource);
        }
        let inode = {
            let mut system = tx.open_table(SYSTEM).map_err(backend)?;
            let next = system
                .get("next_inode")
                .map_err(backend)?
                .ok_or_else(|| corrupt("missing inode counter"))?
                .value()
                .checked_add(1)
                .ok_or(Error::Resource)?;
            if next > self.inode_limit.load(Ordering::Acquire) {
                return Err(Error::Resource);
            }
            system.insert("next_inode", next).map_err(backend)?;
            next
        };
        let now = Time::now();
        let node = Node {
            data_change: 1,
            base: None,
            base_visible: 0,
            attrs: Attributes {
                inode,
                generation: 1,
                kind: Kind::File,
                size: 0,
                mode: 0o644,
                uid: 0,
                gid: 0,
                nlink: 0,
                change: 1,
                atime: now,
                mtime: now,
                ctime: now,
                exclusive_verifier: None,
            },
            parent: 1,
            target: String::new(),
        };
        save_node(&tx, &node)?;
        tx.open_table(STAGES)
            .map_err(backend)?
            .insert(inode, &[1u8][..])
            .map_err(backend)?;
        tx.commit().map_err(uncertain)?;
        Ok(inode)
    }
    fn abandon_stage(&self, inode: u64) -> Result<()> {
        let _inode = self.locks[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        let mut tx = self.begin_write()?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        let removed = tx
            .open_table(STAGES)
            .map_err(backend)?
            .remove(inode)
            .map_err(backend)?
            .is_some();
        tx.commit().map_err(uncertain)?;
        if removed {
            self.reclaim_unlinked_inner(inode, true)?;
        }
        Ok(())
    }
    pub(crate) fn recover_stages(&self) -> Result<()> {
        loop {
            let stages = {
                let tx = self.database.begin_read().map_err(backend)?;
                let table = tx.open_table(STAGES).map_err(backend)?;
                let mut ids = Vec::new();
                for row in table.iter().map_err(backend)?.take(128) {
                    let (k, _) = row.map_err(backend)?;
                    ids.push(k.value());
                }
                ids
            };
            if stages.is_empty() {
                break;
            }
            for inode in stages {
                self.abandon_stage(inode)?;
            }
        }
        Ok(())
    }

    pub fn replace_object(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
    ) -> Result<(Attributes, ChunkId)> {
        match self.replace_staged(parent, name, input, condition, metadata, (None, None))? {
            super::StageOutcome::New(attributes, hash) => Ok((attributes, hash)),
            super::StageOutcome::Replay(_) | super::StageOutcome::Published(_) => {
                Err(corrupt("unexpected ordinary publication replay"))
            }
        }
    }
    pub fn replace_object_properties(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
        properties: &[contracts::FileProperty],
    ) -> Result<(Attributes, ChunkId)> {
        crate::properties::encode(properties)?;
        match self.replace_staged(
            parent,
            name,
            input,
            condition,
            metadata,
            (None, Some(properties)),
        )? {
            super::StageOutcome::New(a, h) => Ok((a, h)),
            _ => Err(corrupt("unexpected property publication replay")),
        }
    }
    pub fn replace_object_once(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        request: &::model::PublicationRequest,
    ) -> Result<::model::ObjectInfo> {
        if let Some(object) = self.reserve_object_publication(request)? {
            return Ok(object);
        }
        match self.replace_staged(
            parent,
            name,
            input,
            condition,
            &request.application_metadata,
            (Some(request), None),
        )? {
            super::StageOutcome::New(_, _) => Err(corrupt("publication ledger result missing")),
            super::StageOutcome::Replay(object) | super::StageOutcome::Published(object) => {
                Ok(object)
            }
        }
    }
    fn replace_staged(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
        extra: (
            Option<&::model::PublicationRequest>,
            Option<&[contracts::FileProperty]>,
        ),
    ) -> Result<super::StageOutcome> {
        let (publication, properties) = extra;
        validate_application_metadata(metadata)?;
        name_key(parent, name)?;
        self.require_approval_healthy()?;
        self.stages_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n < 4 { Some(n + 1) } else { None }
            })
            .map_err(|_| Error::Resource)?;
        let _permit = Permit(&self.stages_active);
        let (inode, hash) = {
            let _recovery = self.recovery.read().map_err(|_| Error::Resource)?;
            let inode = self.begin_stage()?;
            let hash = if let Some(writer) = &self.atomic_writer {
                let prepared = (|| {
                    let operation = self.allocator.allocate_operation(self.dataset)?;
                    let intent = operation_key(self.dataset, operation);
                    let mut tx = self.begin_write()?;
                    tx.set_durability(Durability::Immediate).map_err(backend)?;
                    Self::admit_intent(&tx)?;
                    tx.open_table(PREPARING)
                        .map_err(backend)?
                        .insert(intent.as_slice(), block_key(inode, u64::MAX).as_slice())
                        .map_err(backend)?;
                    tx.commit().map_err(uncertain)?;
                    Ok((operation, intent))
                })();
                let (operation, intent) = match prepared {
                    Ok(intent) => intent,
                    Err(error) => {
                        let _ = self.abandon_stage(inode);
                        return Err(error);
                    }
                };
                let receipt = match writer.prepare_stream(self.dataset, operation, input) {
                    Ok(receipt) => receipt,
                    Err(error) => {
                        let _ = self.abort_intent(&intent);
                        let _ = self.abandon_stage(inode);
                        return Err(error);
                    }
                };
                if receipt.dataset_id != self.dataset || receipt.operation_id != operation {
                    let _ = self.abort_intent(&intent);
                    let _ = self.abandon_stage(inode);
                    return Err(corrupt("Blob returned a mismatched base extent"));
                }
                let tx = self.begin_write()?;
                let mut node = crate::directory::common::node_in(&tx, inode)?;
                node.attrs.size = receipt.logical_bytes;
                node.base_visible = receipt.logical_bytes;
                node.base = Some(receipt.clone());
                node.touch(true)?;
                save_node(&tx, &node)?;
                tx.open_table(PREPARING)
                    .map_err(backend)?
                    .remove(intent.as_slice())
                    .map_err(backend)?;
                tx.open_table(DECISIONS)
                    .map_err(backend)?
                    .insert(intent.as_slice(), encode_receipt(&receipt).as_slice())
                    .map_err(backend)?;
                tx.commit().map_err(uncertain)?;
                let _ = self.finalize(&receipt);
                receipt.content_hash
            } else {
                let mut hash = blake3::Hasher::new();
                let mut offset = 0u64;
                let mut buffer = [0u8; BLOCK_BYTES];
                let staged = (|| -> Result<()> {
                    loop {
                        let mut length = 0;
                        while length < buffer.len() {
                            match input.read(&mut buffer[length..]) {
                                Ok(0) => break,
                                Ok(n) => length += n,
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(e) => return Err(e.into()),
                            }
                        }
                        if length == 0 {
                            break;
                        }
                        self.write_internal(inode, offset, &buffer[..length], true)?;
                        hash.update(&buffer[..length]);
                        offset = offset.checked_add(length as u64).ok_or(Error::Invalid)?;
                    }
                    Ok(())
                })();
                if let Err(error) = staged {
                    let _ = self.abandon_stage(inode);
                    return Err(error);
                }
                ChunkId(*hash.finalize().as_bytes())
            };
            (inode, hash)
        };
        match self.publish_stage(
            inode,
            (parent, name),
            condition,
            metadata,
            hash,
            (publication, properties),
        ) {
            Ok(outcome) => {
                if matches!(outcome, super::StageOutcome::Replay(_))
                    && let Ok(_recovery) = self.recovery.read()
                {
                    let _ = self.abandon_stage(inode);
                }
                Ok(outcome)
            }
            Err(error @ Error::Storage(::model::Error::OutcomeUnknown(_))) => Err(error),
            Err(error) => {
                if let Ok(_recovery) = self.recovery.read() {
                    let _ = self.abandon_stage(inode);
                }
                Err(error)
            }
        }
    }
}
