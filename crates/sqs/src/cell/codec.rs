//! Sealed binary codec (`GJSQC1`) for SQS queue cell WAL/overlay records and FIFO dedup state.

use contracts::{slab::ExtentPtr, sqs::SqsMessageAttributeValue};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SQS_CELL_RECORD_MAGIC: &[u8; 6] = &Magic::SqsCellRecord.as_6();
const SQS_CELL_RECORD_VERSION: u16 = 1;
const MAX_CELL_RECORD_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PayloadStorage {
    Inline(Vec<u8>),
    Slab(ExtentPtr),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessageRecord {
    pub seq: u64,
    pub cell: u16,
    pub message_id: String,
    pub sent_ts_ms: u64,
    pub visible_at_ms: u64,
    pub receive_count: u32,
    pub first_receive_ts_ms: Option<u64>,
    pub group_id: Option<String>,
    pub dedup_id: Option<String>,
    pub sequence_number: Option<String>,
    pub md5_of_body: String,
    pub md5_of_attributes: Option<String>,
    pub md5_of_system_attributes: Option<String>,
    pub message_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    pub message_system_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    pub payload: PayloadStorage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDedupRecord {
    pub expires_at_ms: u64,
    pub message_id: String,
    pub sequence_number: Option<String>,
    pub md5_of_body: String,
    pub md5_of_attributes: Option<String>,
    pub md5_of_system_attributes: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellKvRecord {
    Message(Box<StoredMessageRecord>),
    Dedup(StoredDedupRecord),
}

pub fn encode_cell_record(rec: &CellKvRecord) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(rec)
        .map_err(|e| Error::InvalidArgument(format!("sqs cell encode error: {e}").into()))?;
    seal_versioned_frame(
        SQS_CELL_RECORD_MAGIC,
        SQS_CELL_RECORD_VERSION,
        Endian::Big,
        payload.len() + 4,
        |w: &mut BinaryWriter| {
            w.write_bytes_u32(&payload, MAX_CELL_RECORD_BYTES, "sqs_cell", Endian::Big)
        },
    )
}

pub fn decode_cell_record(bytes: &[u8]) -> Result<CellKvRecord> {
    let mut r: BinaryReader<'_> = open_sealed_frame(
        bytes,
        SQS_CELL_RECORD_MAGIC,
        SQS_CELL_RECORD_VERSION,
        Endian::Big,
        "sqs_cell",
    )?;
    let payload = r.read_bytes_u32(MAX_CELL_RECORD_BYTES, "sqs_cell", Endian::Big)?;
    r.finish()?;
    serde_json::from_slice(payload)
        .map_err(|e| Error::Corruption(format!("corrupt sqs cell record: {e}").into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn cell_record_codec_satisfies_sealed_contract_and_rejects_json() {
        let msg = CellKvRecord::Message(Box::new(StoredMessageRecord {
            seq: 42,
            cell: 3,
            message_id: "msg-1".into(),
            sent_ts_ms: 1_700_000_000_000,
            visible_at_ms: 1_700_000_000_000,
            receive_count: 1,
            first_receive_ts_ms: Some(1_700_000_001_000),
            group_id: Some("g1".into()),
            dedup_id: Some("d1".into()),
            sequence_number: Some("00000000000000000001".into()),
            md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
            md5_of_attributes: None,
            md5_of_system_attributes: None,
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            payload: PayloadStorage::Inline(b"hello".to_vec()),
        }));
        assert_sealed_codec_contract(
            &msg,
            Magic::SqsCellRecord,
            encode_cell_record,
            decode_cell_record,
        );
        assert_rejects_legacy_json(decode_cell_record);

        let dedup = CellKvRecord::Dedup(StoredDedupRecord {
            expires_at_ms: 1_700_000_300_000,
            message_id: "msg-1".into(),
            sequence_number: Some("00000000000000000001".into()),
            md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
            md5_of_attributes: None,
            md5_of_system_attributes: None,
        });
        assert_sealed_codec_contract(
            &dedup,
            Magic::SqsCellRecord,
            encode_cell_record,
            decode_cell_record,
        );
    }
}
