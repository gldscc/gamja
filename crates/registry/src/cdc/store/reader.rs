//! Bounded-window streaming reader over multipart upload parts for FastCDC chunking.

use crate::{
    server::State,
    storage,
    upload::Upload,
    wire::{Error, Result},
};
use contracts::{ObjectService, StateStore};
use model::{DatasetId, ObjectInfo};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Read;

pub(super) const PART_STREAM_WINDOW_BYTES: u64 = 1024 * 1024;

pub(super) struct PartReader<'a> {
    objects: &'a dyn ObjectService,
    records: &'a dyn StateStore,
    dataset: DatasetId,
    upload_id: &'a str,
    parts: u32,
    next_part: u32,
    current_object: Option<ObjectInfo>,
    current_offset: u64,
    pub(super) current_data: Vec<u8>,
    current_pos: usize,
    pub(super) full_hash: Sha256,
    pub(super) total_bytes: u64,
}

impl<'a> PartReader<'a> {
    pub(super) fn new(state: &'a State, value: &'a Upload) -> Self {
        Self::from_ports(
            state.objects.as_ref(),
            state.records.as_ref(),
            state.config.dataset,
            &value.id,
            value.parts,
        )
    }

    pub(super) fn from_ports(
        objects: &'a dyn ObjectService,
        records: &'a dyn StateStore,
        dataset: DatasetId,
        upload_id: &'a str,
        parts: u32,
    ) -> Self {
        Self {
            objects,
            records,
            dataset,
            upload_id,
            parts,
            next_part: 0,
            current_object: None,
            current_offset: 0,
            current_data: Vec::new(),
            current_pos: 0,
            full_hash: Sha256::new(),
            total_bytes: 0,
        }
    }

    fn load_next_part(&mut self) -> Result<bool> {
        loop {
            if let Some(object) = &self.current_object {
                let remaining = object.size.saturating_sub(self.current_offset);
                if remaining > 0 {
                    let take = remaining.min(PART_STREAM_WINDOW_BYTES);
                    let needed = usize::try_from(take).map_err(|_| {
                        Error::new(
                            500,
                            "UNKNOWN",
                            "stream window size exceeds addressable memory",
                        )
                    })?;
                    self.current_data.clear();
                    if self.current_data.capacity() < needed {
                        self.current_data.reserve_exact(needed);
                    }
                    self.objects.get_range(
                        object,
                        self.current_offset,
                        take,
                        &mut self.current_data,
                    )?;
                    if self.current_data.len() as u64 != take {
                        return Err(Error::new(500, "UNKNOWN", "upload part short read"));
                    }
                    self.current_offset += take;
                    self.current_pos = 0;
                    return Ok(true);
                }
                self.current_object = None;
                self.current_offset = 0;
            }

            if self.next_part >= self.parts {
                return Ok(false);
            }
            let pkey = format!("part/{}/{:08}", self.upload_id, self.next_part);
            let (part, _) = storage::load_from::<PartRef>(self.records, &pkey)?
                .ok_or_else(|| Error::new(500, "UNKNOWN", "upload part metadata missing"))?;
            let object = self.objects.head_object(self.dataset, &part.key)?;
            if object.size != part.bytes {
                return Err(Error::new(500, "UNKNOWN", "upload part size mismatch"));
            }
            self.next_part += 1;
            self.current_object = Some(object);
            self.current_offset = 0;
        }
    }
}

#[derive(Deserialize)]
struct PartRef {
    key: String,
    bytes: u64,
}

impl Read for PartReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.current_pos < self.current_data.len() {
                let avail = &self.current_data[self.current_pos..];
                let take = avail.len().min(out.len());
                out[..take].copy_from_slice(&avail[..take]);
                self.full_hash.update(&out[..take]);
                self.current_pos += take;
                self.total_bytes += take as u64;
                return Ok(take);
            }
            match self.load_next_part() {
                Ok(true) => continue,
                Ok(false) => return Ok(0),
                Err(err) => return Err(std::io::Error::other(model::Error::from(err))),
            }
        }
    }
}
