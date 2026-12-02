use md5::{Digest, Md5};
use s3s::dto::CompletedPart;
use std::{
    io::{self, Read},
    sync::Arc,
};

use super::{records::*, *};

struct Current {
    record: PartRecord,
    object: model::ObjectInfo,
    offset: u64,
    hash: Md5,
}

/// At most one part descriptor and one caller-supplied frame, never all part bodies/descriptors.
pub(super) struct PartsReader {
    state: Arc<crate::server::State>,
    upload: String,
    dataset: u64,
    selected: Arc<Vec<CompletedPart>>,
    index: usize,
    current: Option<Current>,
}
impl PartsReader {
    pub fn new(
        state: Arc<crate::server::State>,
        upload: String,
        dataset: u64,
        selected: Arc<Vec<CompletedPart>>,
    ) -> Self {
        Self {
            state,
            upload,
            dataset,
            selected,
            index: 0,
            current: None,
        }
    }
}
fn io_error(_error: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid persisted multipart data",
    )
}
impl Read for PartsReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if self
                .current
                .as_ref()
                .is_some_and(|part| part.offset == part.record.part.bytes)
                && let Some(part) = self.current.take()
                && hex::encode(part.hash.finalize()) != part.record.part.etag
            {
                return Err(io_error("checksum mismatch"));
            }
            let Some(current) = self.current.as_mut() else {
                let Some(selected) = self.selected.get(self.index) else {
                    return Ok(0);
                };
                self.index += 1;
                let number = selected
                    .part_number
                    .ok_or_else(|| io_error("missing part number"))?;
                let record = load::<PartRecord>(&self.state, &part_key(&self.upload, number))
                    .map_err(io_error)?
                    .ok_or_else(|| io_error("missing part"))?
                    .value;
                if record.dataset != self.dataset
                    || record.part.number != number
                    || record.part.version != 1
                    || record.part.bytes > self.state.config.limits.max_object_bytes
                    || selected.e_tag.as_ref().and_then(s3s::dto::ETag::as_strong)
                        != Some(record.part.etag.as_str())
                {
                    return Err(io_error("part identity mismatch"));
                }
                crate::server::safe_id(&record.part.data).map_err(io_error)?;
                let object = self
                    .state
                    .config
                    .multipart
                    .persistent_state
                    .parts
                    .head_object(
                        model::DatasetId(record.dataset),
                        &data_key(&self.upload, &record.part.data),
                    )
                    .map_err(io_error)?;
                if object.size != record.part.bytes {
                    return Err(io_error("part size mismatch"));
                }
                self.current = Some(Current {
                    record,
                    object,
                    offset: 0,
                    hash: Md5::new(),
                });
                continue;
            };
            let size = (current.record.part.bytes - current.offset)
                .min(output.len() as u64)
                .min(64 * 1024) as usize;
            let mut cursor = io::Cursor::new(&mut output[..size]);
            self.state
                .config
                .multipart
                .persistent_state
                .parts
                .get_range(&current.object, current.offset, size as u64, &mut cursor)
                .map_err(io_error)?;
            if cursor.position() != size as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Truncated private multipart body",
                ));
            }
            current.hash.update(&output[..size]);
            current.offset += size as u64;
            return Ok(size);
        }
    }
}
