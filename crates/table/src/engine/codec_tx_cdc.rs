//! Binary codecs for 2PC prepared transaction locks (`GJTL01`), CDC outbox (`GJCD01`), and key helpers.

use crate::{
    engine::{
        codec::{
            ROW_TAG_CHUNKED, ROW_TAG_INLINE, ROW_TAG_OVERFLOW, corrupt, decode_chunked_payload,
            decode_item_bytes, encode_inline_or_chunked_tx, encode_item_bytes, parse_overflow_ptr,
        },
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    AttributeValue, CdcEventKind, DistanceMetric, Item, KeyScalar, PartitionId, QuantizationKind,
    TableId, TableKey, TableStreamRecord, TransactId, TransactWriteAction, decode_transact_action,
    encode_item_into, encode_transact_action_into,
};
use model::{Error, Result};
use volume::Snapshot;

const LOCK_REC_MAGIC: &[u8; 6] = b"GJTL01";
const MAX_LOCK_KEY_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct PreparedTxRecord {
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
    pub table_id: TableId,
    pub row_key: Vec<u8>,
    pub lock_key: Vec<u8>,
    pub action: TransactWriteAction,
    pub expected_old_hash: Option<[u8; 32]>,
}

impl PreparedTxRecord {
    pub fn global_record_key(tx_id: TransactId, partition_id: PartitionId) -> Result<Vec<u8>> {
        let mut suffix = Vec::with_capacity(4 + 16 + 8);
        suffix.extend_from_slice(b"2pc/");
        suffix.extend_from_slice(&tx_id.0);
        suffix.extend_from_slice(&partition_id.get().to_be_bytes());
        keys::global_meta_key(&suffix)
    }

    pub fn global_lock_key(row_key: &[u8]) -> Result<Vec<u8>> {
        let mut suffix = Vec::with_capacity(9 + row_key.len());
        suffix.extend_from_slice(b"2pc_lock/");
        suffix.extend_from_slice(row_key);
        keys::global_meta_key(&suffix)
    }

    /// Encodes this 2PC prepared transaction lock record in compact deterministic `GJTL01` format.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let row_len = u32::try_from(self.row_key.len())
            .ok()
            .filter(|&n| n as usize <= MAX_LOCK_KEY_BYTES)
            .ok_or(Error::InvalidArgument("2pc row_key exceeds bound"))?;
        let lock_len = u32::try_from(self.lock_key.len())
            .ok()
            .filter(|&n| n as usize <= MAX_LOCK_KEY_BYTES)
            .ok_or(Error::InvalidArgument("2pc lock_key exceeds bound"))?;

        let mut out = Vec::with_capacity(128 + self.row_key.len() + self.lock_key.len());
        out.extend_from_slice(LOCK_REC_MAGIC);
        out.extend_from_slice(&self.tx_id.0);
        out.extend_from_slice(&self.partition_id.get().to_be_bytes());
        out.extend_from_slice(&self.table_id.get().to_be_bytes());
        out.extend_from_slice(&row_len.to_be_bytes());
        out.extend_from_slice(&self.row_key);
        out.extend_from_slice(&lock_len.to_be_bytes());
        out.extend_from_slice(&self.lock_key);
        match &self.expected_old_hash {
            None => out.push(0),
            Some(hash) => {
                out.push(1);
                out.extend_from_slice(hash);
            }
        }
        let act_len_pos = out.len();
        out.extend_from_slice(&[0u8; 4]);
        let act_start = out.len();
        encode_transact_action_into(&self.action, &mut out)?;
        let act_len = u32::try_from(out.len() - act_start)
            .map_err(|_| Error::InvalidArgument("2pc action exceeds u32"))?;
        out[act_len_pos..act_len_pos + 4].copy_from_slice(&act_len.to_be_bytes());
        Ok(out)
    }

    /// Decodes a `GJTL01` 2PC prepared transaction lock record with strict bounds checks.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const HEADER_BYTES: usize = 6 + 16 + 8 + 8 + 4;
        if bytes.len() < HEADER_BYTES || &bytes[..6] != LOCK_REC_MAGIC {
            return Err(corrupt("invalid PreparedTxRecord header"));
        }
        let tx_id = TransactId(bytes[6..22].try_into().unwrap());
        tx_id.validate()?;
        let partition_id = PartitionId(u64::from_be_bytes(bytes[22..30].try_into().unwrap()));
        partition_id.validate()?;
        let table_id = TableId(u64::from_be_bytes(bytes[30..38].try_into().unwrap()));
        table_id.validate()?;

        let mut pos = 38usize;
        let row_len = read_bounded_len(bytes, &mut pos, MAX_LOCK_KEY_BYTES, "2pc row_key")?;
        let row_key = bytes[pos..pos + row_len].to_vec();
        pos += row_len;

        let lock_len = read_bounded_len(bytes, &mut pos, MAX_LOCK_KEY_BYTES, "2pc lock_key")?;
        let lock_key = bytes[pos..pos + lock_len].to_vec();
        pos += lock_len;

        let has_hash = *bytes
            .get(pos)
            .ok_or_else(|| corrupt("truncated 2pc expected_old_hash flag"))?;
        pos += 1;
        let expected_old_hash = match has_hash {
            0 => None,
            1 => {
                if pos + 32 > bytes.len() {
                    return Err(corrupt("truncated 2pc expected_old_hash"));
                }
                let hash: [u8; 32] = bytes[pos..pos + 32].try_into().unwrap();
                pos += 32;
                Some(hash)
            }
            _ => return Err(corrupt("invalid 2pc expected_old_hash flag")),
        };

        let act_len = read_bounded_len(
            bytes,
            &mut pos,
            contracts::table::MAX_WIRE_FRAME_BYTES,
            "2pc action",
        )?;
        let action = decode_transact_action(&bytes[pos..pos + act_len])?;
        pos += act_len;
        if pos != bytes.len() {
            return Err(corrupt("trailing bytes in PreparedTxRecord"));
        }
        Ok(Self {
            tx_id,
            partition_id,
            table_id,
            row_key,
            lock_key,
            action,
            expected_old_hash,
        })
    }
}

fn read_bounded_len(bytes: &[u8], pos: &mut usize, max_len: usize, label: &str) -> Result<usize> {
    if *pos + 4 > bytes.len() {
        return Err(Error::Corruption(format!("truncated {label} length")));
    }
    let len = u32::from_be_bytes(bytes[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if len > max_len || *pos + len > bytes.len() {
        return Err(Error::Corruption(format!(
            "{label} length exceeds bound or payload"
        )));
    }
    Ok(len)
}

/// Serializes a `TableStreamRecord` for `/cdc/<seq>` B+Tree storage without double-copying.
pub fn encode_cdc_for_write_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    cdc_key: &[u8],
    rec: &TableStreamRecord,
) -> Result<Vec<u8>> {
    encode_inline_or_chunked_tx(tx, table_id, cdc_key, None, |out| {
        encode_cdc_record_into(rec, out)
    })
}

/// Reads and decodes a stored `/cdc/<seq>` record from a `volume::Snapshot`.
pub fn decode_cdc_from_snapshot(snap: &Snapshot, raw: &[u8]) -> Result<TableStreamRecord> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty stored CDC record"))?;
    match tag {
        ROW_TAG_INLINE => decode_cdc_record(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            snap.read_bytes(addr, &mut buf)?;
            decode_cdc_record(&buf)
        }
        ROW_TAG_CHUNKED => {
            let buf = decode_chunked_payload(rest, |k| Ok(snap.get(k)?.map(|v| v.to_vec())))?;
            decode_cdc_record(&buf)
        }
        _ => Err(corrupt("unknown stored CDC tag")),
    }
}

/// Binary-encodes a `TableStreamRecord` for `/cdc/<seq>` outbox storage (`GJCD01`).
pub fn encode_cdc_record(rec: &TableStreamRecord) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    encode_cdc_record_into(rec, &mut out)?;
    Ok(out)
}

fn encode_cdc_record_into(rec: &TableStreamRecord, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(b"GJCD01");
    out.extend_from_slice(&rec.table_id.get().to_be_bytes());
    out.extend_from_slice(&rec.partition_id.get().to_be_bytes());
    out.extend_from_slice(&rec.sequence.to_be_bytes());
    out.extend_from_slice(&rec.timestamp_ms.to_be_bytes());
    out.push(match rec.kind {
        CdcEventKind::Insert => 0,
        CdcEventKind::Modify => 1,
        CdcEventKind::Remove => 2,
    });
    let pk_ord = rec.key.pk.encode_order_key()?;
    let pk_len = u16::try_from(pk_ord.len()).map_err(|_| Error::InvalidArgument("pk too long"))?;
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&pk_ord);
    match &rec.key.sk {
        None => out.push(0),
        Some(sk) => {
            out.push(1);
            let sk_ord = sk.encode_order_key()?;
            let sk_len =
                u16::try_from(sk_ord.len()).map_err(|_| Error::InvalidArgument("sk too long"))?;
            out.extend_from_slice(&sk_len.to_be_bytes());
            out.extend_from_slice(&sk_ord);
        }
    }
    write_opt_item(out, rec.old_image.as_ref())?;
    write_opt_item(out, rec.new_image.as_ref())?;
    Ok(())
}

/// Decodes a binary `TableStreamRecord` from `/cdc/<seq>`.
pub fn decode_cdc_record(bytes: &[u8]) -> Result<TableStreamRecord> {
    if bytes.len() < 41 || &bytes[..6] != b"GJCD01" {
        return Err(corrupt("invalid CDC record magic"));
    }
    let table_id = TableId(u64::from_be_bytes(bytes[6..14].try_into().unwrap()));
    let partition_id = PartitionId(u64::from_be_bytes(bytes[14..22].try_into().unwrap()));
    let sequence = u64::from_be_bytes(bytes[22..30].try_into().unwrap());
    let timestamp_ms = u64::from_be_bytes(bytes[30..38].try_into().unwrap());
    let kind = match bytes[38] {
        0 => CdcEventKind::Insert,
        1 => CdcEventKind::Modify,
        2 => CdcEventKind::Remove,
        _ => return Err(corrupt("invalid CDC event kind")),
    };
    let mut pos = 39usize;
    let pk_len = u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    if pos + pk_len + 1 > bytes.len() {
        return Err(corrupt("truncated CDC pk"));
    }
    let (pk, rem) = keys::decode_order_key(&bytes[pos..pos + pk_len])?;
    if !rem.is_empty() {
        return Err(corrupt("trailing bytes in CDC pk"));
    }
    pos += pk_len;
    let has_sk = bytes[pos];
    pos += 1;
    let sk = match has_sk {
        0 => None,
        1 => {
            if pos + 2 > bytes.len() {
                return Err(corrupt("truncated CDC sk len"));
            }
            let sk_len = u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + sk_len > bytes.len() {
                return Err(corrupt("truncated CDC sk"));
            }
            let (sk_val, rem) = keys::decode_order_key(&bytes[pos..pos + sk_len])?;
            if !rem.is_empty() {
                return Err(corrupt("trailing bytes in CDC sk"));
            }
            pos += sk_len;
            Some(sk_val)
        }
        _ => return Err(corrupt("invalid CDC sk flag")),
    };
    let old_image = read_opt_item(bytes, &mut pos)?;
    let new_image = read_opt_item(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err(corrupt("trailing bytes in CDC record"));
    }
    Ok(TableStreamRecord {
        table_id,
        partition_id,
        sequence,
        timestamp_ms,
        kind,
        key: TableKey { pk, sk },
        old_image,
        new_image,
    })
}

fn write_opt_item(out: &mut Vec<u8>, item: Option<&Item>) -> Result<()> {
    match item {
        None => out.push(0),
        Some(doc) => {
            out.push(1);
            let len_pos = out.len();
            out.extend_from_slice(&[0u8; 4]);
            let item_start = out.len();
            encode_item_into(doc, out)?;
            let len = u32::try_from(out.len() - item_start)
                .map_err(|_| Error::InvalidArgument("CDC image exceeds u32"))?;
            out[len_pos..len_pos + 4].copy_from_slice(&len.to_be_bytes());
        }
    }
    Ok(())
}

fn read_opt_item(bytes: &[u8], pos: &mut usize) -> Result<Option<Item>> {
    let tag = *bytes
        .get(*pos)
        .ok_or_else(|| corrupt("truncated CDC opt"))?;
    *pos += 1;
    match tag {
        0 => Ok(None),
        1 => {
            if *pos + 4 > bytes.len() {
                return Err(corrupt("truncated CDC image length"));
            }
            let len = u32::from_be_bytes(bytes[*pos..*pos + 4].try_into().unwrap()) as usize;
            *pos += 4;
            if *pos + len > bytes.len() {
                return Err(corrupt("truncated CDC image payload"));
            }
            let item = decode_item_bytes(&bytes[*pos..*pos + len])?;
            *pos += len;
            Ok(Some(item))
        }
        _ => Err(corrupt("invalid CDC opt tag")),
    }
}

/// Converts contracts `DistanceMetric` into `vector::DistanceMetric`.
pub const fn to_vector_metric(metric: DistanceMetric) -> vector::DistanceMetric {
    match metric {
        DistanceMetric::L2 => vector::DistanceMetric::L2,
        DistanceMetric::Cosine => vector::DistanceMetric::Cosine,
        DistanceMetric::Dot => vector::DistanceMetric::Dot,
    }
}

/// Converts contracts `QuantizationKind` into `vector::QuantizerKind`.
pub const fn to_vector_quantizer(q: QuantizationKind) -> vector::QuantizerKind {
    match q {
        QuantizationKind::Float32 => vector::QuantizerKind::Float32,
        QuantizationKind::Float16 => vector::QuantizerKind::Float16,
        QuantizationKind::Int8Scalar => vector::QuantizerKind::Int8Scalar,
        QuantizationKind::BinaryRaBitQ => vector::QuantizerKind::BinaryRaBitQ,
    }
}

/// Computes an item's BLAKE3 hash from its encoded representation (for 2PC optimistic checks).
pub fn hash_opt_item(item: Option<&Item>) -> Result<Option<[u8; 32]>> {
    match item {
        None => Ok(None),
        Some(doc) => {
            let encoded = encode_item_bytes(doc)?;
            Ok(Some(*blake3::hash(&encoded).as_bytes()))
        }
    }
}

/// Decodes a `pk_ord` slice from a primary `row_key`.
pub fn parse_pk_ord_from_row_key(table_id: TableId, raw: &[u8]) -> Result<&[u8]> {
    let prefix = keys::row_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| corrupt("row key missing prefix"))?;
    let (_, after_pk) = keys::decode_order_key(rest)?;
    let pk_len = rest.len() - after_pk.len();
    Ok(&rest[..pk_len])
}

/// Encodes `KeyScalar` directly from `AttributeValue` matching `AttributeType`.
pub fn key_scalar_from_attr(
    val: &AttributeValue,
    expected: contracts::table::AttributeType,
) -> Result<KeyScalar> {
    val.as_key_scalar(expected)
}
