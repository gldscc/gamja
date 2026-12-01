//! Binary wire framing (`GJTBS1`) for `:7000` Table partition-split maintenance RPCs
//! and helper constants for `/v1/table/*` routes.

use contracts::table::{
    MAX_PARTITION_BOUNDARY_BYTES, MAX_WIRE_FRAME_BYTES, TableId, TableSchema, decode_table_schema,
    encode_table_schema,
};
use model::{Error, Result};

pub(crate) const PATH_OP: &str = "/v1/table/op";
pub(crate) const PATH_ADMIN: &str = "/v1/table/admin";
pub(crate) const PATH_SPLIT: &str = "/v1/table/split";

/// Maximum split maintenance frame accepted by `/v1/table/split` (64 MiB).
pub(crate) const MAX_SPLIT_FRAME_BYTES: usize = 64 * 1024 * 1024;

const SPLIT_WIRE_MAGIC: &[u8; 6] = b"GJTBS1";
const KIND_REQ: u8 = 1;
const KIND_RESP: u8 = 2;

const CMD_FIND_MEDIAN: u8 = 1;
const CMD_EXPORT_SNAPSHOT: u8 = 2;
const CMD_IMPORT_SNAPSHOT: u8 = 3;
const CMD_SEAL_RANGE: u8 = 4;
const CMD_SYNC_SCHEMA: u8 = 5;
const CMD_DROP_SCHEMA: u8 = 6;
const CMD_ACK: u8 = 5;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TableSplitRequest {
    FindMedianSplitKey {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
    },
    ExportRangeSnapshot {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
    },
    ImportRangeSnapshot {
        bytes: Vec<u8>,
    },
    SealSplitRange {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
    },
    SyncTableSchema {
        schema: Box<TableSchema>,
    },
    DropTableSchema {
        table_id: TableId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TableSplitResponse {
    MedianSplitKey(Option<Vec<u8>>),
    RangeSnapshot(Vec<u8>),
    ImportedRows(u64),
    SealedEpoch(u64),
    Ack,
}

/// Returns `true` when `error` indicates a split/moved/stale-epoch partition rejection
/// eligible for a transparent 1-hop directory refresh and retry.
pub fn is_partition_moved_error(error: &Error) -> bool {
    let Error::Conflict(msg) = error else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("partition moved")
        || lower.contains("partition_moved")
        || lower.contains("out of active split range")
        || lower.contains("stale partition")
        || lower.contains("wrong partition")
}

/// Returns `true` when `error` indicates a moved partition or partition-epoch/split-range
/// mismatch that should trigger a directory refresh and retry.
pub fn is_partition_retryable_error(error: &Error) -> bool {
    if is_partition_moved_error(error) {
        return true;
    }
    let Error::Conflict(msg) = error else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("partitionepochmismatch")
        || lower.contains("partition_epoch_mismatch")
        || lower.contains("partition epoch")
        || lower.contains("epoch mismatch")
        || lower.contains("split range")
}

pub(crate) fn encode_split_request(req: &TableSplitRequest) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(SPLIT_WIRE_MAGIC);
    out.push(KIND_REQ);
    match req {
        TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk,
            end_pk,
        } => {
            out.push(CMD_FIND_MEDIAN);
            write_range(&mut out, *table_id, start_pk, end_pk.as_deref())?;
        }
        TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk,
            end_pk,
        } => {
            out.push(CMD_EXPORT_SNAPSHOT);
            write_range(&mut out, *table_id, start_pk, end_pk.as_deref())?;
        }
        TableSplitRequest::ImportRangeSnapshot { bytes } => {
            if bytes.is_empty() || bytes.len() > MAX_SPLIT_FRAME_BYTES - 16 {
                return Err(Error::InvalidArgument(
                    "split snapshot payload exceeds size limit",
                ));
            }
            out.push(CMD_IMPORT_SNAPSHOT);
            write_bytes_u32(&mut out, bytes)?;
        }
        TableSplitRequest::SealSplitRange {
            table_id,
            start_pk,
            end_pk,
        } => {
            out.push(CMD_SEAL_RANGE);
            write_range(&mut out, *table_id, start_pk, end_pk.as_deref())?;
        }
        TableSplitRequest::SyncTableSchema { schema } => {
            let encoded = encode_table_schema(schema)?;
            out.push(CMD_SYNC_SCHEMA);
            write_bytes_u32(&mut out, &encoded)?;
        }
        TableSplitRequest::DropTableSchema { table_id } => {
            table_id.validate()?;
            out.push(CMD_DROP_SCHEMA);
            out.extend_from_slice(&table_id.get().to_be_bytes());
        }
    }
    Ok(out)
}

pub(crate) fn decode_split_request(bytes: &[u8]) -> Result<TableSplitRequest> {
    let mut cur = parse_header(bytes, KIND_REQ, MAX_SPLIT_FRAME_BYTES)?;
    let cmd = take_u8(&mut cur)?;
    let req = match cmd {
        CMD_FIND_MEDIAN => {
            let (table_id, start_pk, end_pk) = read_range(&mut cur)?;
            TableSplitRequest::FindMedianSplitKey {
                table_id,
                start_pk,
                end_pk,
            }
        }
        CMD_EXPORT_SNAPSHOT => {
            let (table_id, start_pk, end_pk) = read_range(&mut cur)?;
            TableSplitRequest::ExportRangeSnapshot {
                table_id,
                start_pk,
                end_pk,
            }
        }
        CMD_IMPORT_SNAPSHOT => {
            let snap = read_bytes_u32(&mut cur, MAX_SPLIT_FRAME_BYTES)?;
            if snap.is_empty() {
                return Err(Error::InvalidArgument("split snapshot payload is empty"));
            }
            TableSplitRequest::ImportRangeSnapshot { bytes: snap }
        }
        CMD_SEAL_RANGE => {
            let (table_id, start_pk, end_pk) = read_range(&mut cur)?;
            TableSplitRequest::SealSplitRange {
                table_id,
                start_pk,
                end_pk,
            }
        }
        CMD_SYNC_SCHEMA => {
            let encoded = read_bytes_u32(&mut cur, MAX_WIRE_FRAME_BYTES)?;
            let schema = decode_table_schema(&encoded)?;
            TableSplitRequest::SyncTableSchema {
                schema: Box::new(schema),
            }
        }
        CMD_DROP_SCHEMA => {
            let table_id = TableId(take_u64(&mut cur)?);
            table_id.validate()?;
            TableSplitRequest::DropTableSchema { table_id }
        }
        _ => return Err(Error::Corruption("unknown table split RPC command".into())),
    };
    if !cur.is_empty() {
        return Err(Error::Corruption(
            "trailing bytes in table split RPC request".into(),
        ));
    }
    Ok(req)
}

pub(crate) fn encode_split_response(resp: &TableSplitResponse) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(SPLIT_WIRE_MAGIC);
    out.push(KIND_RESP);
    match resp {
        TableSplitResponse::MedianSplitKey(key) => {
            out.push(CMD_FIND_MEDIAN);
            match key {
                None => out.push(0),
                Some(k) => {
                    validate_boundary(k)?;
                    out.push(1);
                    write_bytes_u32(&mut out, k)?;
                }
            }
        }
        TableSplitResponse::RangeSnapshot(bytes) => {
            if bytes.len() > MAX_SPLIT_FRAME_BYTES - 16 {
                return Err(Error::InvalidArgument(
                    "exported split snapshot exceeds frame limit",
                ));
            }
            out.push(CMD_EXPORT_SNAPSHOT);
            write_bytes_u32(&mut out, bytes)?;
        }
        TableSplitResponse::ImportedRows(rows) => {
            out.push(CMD_IMPORT_SNAPSHOT);
            out.extend_from_slice(&rows.to_be_bytes());
        }
        TableSplitResponse::SealedEpoch(epoch) => {
            out.push(CMD_SEAL_RANGE);
            out.extend_from_slice(&epoch.to_be_bytes());
        }
        TableSplitResponse::Ack => {
            out.push(CMD_ACK);
        }
    }
    Ok(out)
}

pub(crate) fn decode_split_response(bytes: &[u8]) -> Result<TableSplitResponse> {
    let mut cur = parse_header(bytes, KIND_RESP, MAX_SPLIT_FRAME_BYTES)?;
    let cmd = take_u8(&mut cur)?;
    let resp = match cmd {
        CMD_FIND_MEDIAN => {
            let present = take_u8(&mut cur)?;
            let key = match present {
                0 => None,
                1 => {
                    let k = read_bytes_u32(&mut cur, MAX_PARTITION_BOUNDARY_BYTES)?;
                    Some(k)
                }
                _ => return Err(Error::Corruption("invalid split key option tag".into())),
            };
            TableSplitResponse::MedianSplitKey(key)
        }
        CMD_EXPORT_SNAPSHOT => {
            let snap = read_bytes_u32(&mut cur, MAX_SPLIT_FRAME_BYTES)?;
            TableSplitResponse::RangeSnapshot(snap)
        }
        CMD_IMPORT_SNAPSHOT => TableSplitResponse::ImportedRows(take_u64(&mut cur)?),
        CMD_SEAL_RANGE => TableSplitResponse::SealedEpoch(take_u64(&mut cur)?),
        CMD_ACK => TableSplitResponse::Ack,
        _ => return Err(Error::Corruption("unknown table split RPC response".into())),
    };
    if !cur.is_empty() {
        return Err(Error::Corruption(
            "trailing bytes in table split RPC response".into(),
        ));
    }
    Ok(resp)
}

fn validate_boundary(key: &[u8]) -> Result<()> {
    if key.len() > MAX_PARTITION_BOUNDARY_BYTES {
        return Err(Error::InvalidArgument(
            "partition boundary exceeds 2048 bytes",
        ));
    }
    Ok(())
}

fn write_range(
    out: &mut Vec<u8>,
    table_id: TableId,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
) -> Result<()> {
    table_id.validate()?;
    validate_boundary(start_pk)?;
    if let Some(end) = end_pk {
        validate_boundary(end)?;
        if start_pk >= end {
            return Err(Error::InvalidArgument(
                "split range start_pk must be strictly less than end_pk",
            ));
        }
    }
    out.extend_from_slice(&table_id.get().to_be_bytes());
    write_bytes_u32(out, start_pk)?;
    match end_pk {
        None => out.push(0),
        Some(end) => {
            out.push(1);
            write_bytes_u32(out, end)?;
        }
    }
    Ok(())
}

fn read_range(cur: &mut &[u8]) -> Result<(TableId, Vec<u8>, Option<Vec<u8>>)> {
    let table_id = TableId(take_u64(cur)?);
    table_id.validate()?;
    let start_pk = read_bytes_u32(cur, MAX_PARTITION_BOUNDARY_BYTES)?;
    let end_pk = match take_u8(cur)? {
        0 => None,
        1 => Some(read_bytes_u32(cur, MAX_PARTITION_BOUNDARY_BYTES)?),
        _ => return Err(Error::Corruption("invalid split end_pk tag".into())),
    };
    if let Some(end) = &end_pk
        && start_pk.as_slice() >= end.as_slice()
    {
        return Err(Error::InvalidArgument(
            "split range start_pk must be strictly less than end_pk",
        ));
    }
    Ok((table_id, start_pk, end_pk))
}

fn parse_header(bytes: &[u8], expected_kind: u8, max_len: usize) -> Result<&[u8]> {
    if bytes.len() > max_len || bytes.len() < SPLIT_WIRE_MAGIC.len() + 2 {
        return Err(Error::Corruption(
            "invalid table split wire frame size".into(),
        ));
    }
    if &bytes[..6] != SPLIT_WIRE_MAGIC {
        return Err(Error::Corruption("invalid table split wire magic".into()));
    }
    if bytes[6] != expected_kind {
        return Err(Error::Corruption(
            "unexpected table split wire frame kind".into(),
        ));
    }
    Ok(&bytes[7..])
}

fn write_bytes_u32(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len())
        .map_err(|_| Error::InvalidArgument("split frame field exceeds u32"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn read_bytes_u32(cur: &mut &[u8], max_len: usize) -> Result<Vec<u8>> {
    let len = take_u32(cur)? as usize;
    if len > max_len || cur.len() < len {
        return Err(Error::Corruption(
            "table split wire slice exceeds bound or truncated".into(),
        ));
    }
    let (head, rest) = cur.split_at(len);
    *cur = rest;
    Ok(head.to_vec())
}

fn take_u8(cur: &mut &[u8]) -> Result<u8> {
    if cur.is_empty() {
        return Err(Error::Corruption("truncated table split frame".into()));
    }
    let b = cur[0];
    *cur = &cur[1..];
    Ok(b)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        return Err(Error::Corruption("truncated table split u32".into()));
    }
    let (head, rest) = cur.split_at(4);
    *cur = rest;
    model::binary::read_u32_be(head)
}

fn take_u64(cur: &mut &[u8]) -> Result<u64> {
    if cur.len() < 8 {
        return Err(Error::Corruption("truncated table split u64".into()));
    }
    let (head, rest) = cur.split_at(8);
    *cur = rest;
    model::binary::read_u64_be(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_partition_retryable_error_matches_moved_and_epoch_conflicts() {
        assert!(is_partition_retryable_error(&Error::Conflict(
            "Partition Moved to shard 2".into()
        )));
        assert!(is_partition_retryable_error(&Error::Conflict(
            "PartitionEpochMismatch: expected 4".into()
        )));
        assert!(is_partition_retryable_error(&Error::Conflict(
            "key outside split range".into()
        )));
        assert!(!is_partition_retryable_error(&Error::Conflict(
            "conditional check failed".into()
        )));
        assert!(!is_partition_retryable_error(&Error::NotFound));
    }
}
