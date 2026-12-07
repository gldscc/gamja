//! Order-preserving binary KV key encodings for SQL rows, secondary indexes, and sequences.

use contracts::rdb::RdbValue;

/// Reserved RDB storage namespace prefix (distinct from `\x82branch*` and table keys).
pub const RDB_NS_PREFIX: &[u8] = b"\x83rdb/";

/// Encode the prefix covering all primary rows of `(root_db_id, table_oid)`.
pub fn table_row_prefix(root_db_id: u32, table_oid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 8);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'r');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out
}

/// Encode a full primary row key for `(root_db_id, table_oid, encoded_pk)`.
pub fn table_row_key(root_db_id: u32, table_oid: u32, encoded_pk: &[u8]) -> Vec<u8> {
    let mut out = table_row_prefix(root_db_id, table_oid);
    out.extend_from_slice(encoded_pk);
    out
}

/// Encode the prefix covering all entries of secondary index `(root_db_id, table_oid, index_oid)`.
pub fn index_prefix(root_db_id: u32, table_oid: u32, index_oid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 12);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'i');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out.extend_from_slice(&index_oid.to_be_bytes());
    out
}

/// Encode a secondary index entry key.
///
/// For `UNIQUE` indexes, the key contains only `encoded_idx_vals` (so collisions map to one KV key);
/// for non-unique indexes, the row's `encoded_pk` is appended for uniqueness and ordered scans.
pub fn index_entry_key(
    root_db_id: u32,
    table_oid: u32,
    index_oid: u32,
    encoded_idx_vals: &[u8],
    encoded_pk: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = index_prefix(root_db_id, table_oid, index_oid);
    out.extend_from_slice(encoded_idx_vals);
    if let Some(pk) = encoded_pk {
        out.push(0x00);
        out.extend_from_slice(pk);
    }
    out
}

/// Encode the sequence counter key for `(root_db_id, table_oid, col_idx)` (`SERIAL`/`IDENTITY` or synthetic rowid).
pub fn sequence_key(root_db_id: u32, table_oid: u32, col_idx: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 10);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'q');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out.extend_from_slice(&col_idx.to_be_bytes());
    out
}

/// Encode a composite tuple of SQL values into lexicographically order-preserving bytes.
pub fn encode_order_key(values: &[RdbValue]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 12);
    for val in values {
        encode_order_value(&mut out, val);
    }
    out
}

fn encode_order_value(out: &mut Vec<u8>, val: &RdbValue) {
    match val {
        RdbValue::Null => out.push(0x00),
        RdbValue::Bool(b) => {
            out.push(0x01);
            out.push(u8::from(*b));
        }
        RdbValue::Int2(v) => {
            out.push(0x02);
            let ordered = (*v as i64) ^ i64::MIN;
            out.extend_from_slice(&ordered.to_be_bytes());
        }
        RdbValue::Int4(v) => {
            out.push(0x02);
            let ordered = (*v as i64) ^ i64::MIN;
            out.extend_from_slice(&ordered.to_be_bytes());
        }
        RdbValue::Int8(v) => {
            out.push(0x02);
            let ordered = (*v) ^ i64::MIN;
            out.extend_from_slice(&ordered.to_be_bytes());
        }
        RdbValue::Float4(v) => {
            out.push(0x03);
            out.extend_from_slice(&ordered_f64(*v as f64).to_be_bytes());
        }
        RdbValue::Float8(v) => {
            out.push(0x03);
            out.extend_from_slice(&ordered_f64(*v).to_be_bytes());
        }
        RdbValue::Numeric(s) => {
            out.push(0x04);
            encode_escaped_bytes(out, s.as_bytes());
        }
        RdbValue::Text(s) | RdbValue::Jsonb(s) => {
            out.push(0x05);
            encode_escaped_bytes(out, s.as_bytes());
        }
        RdbValue::Bytea(b) => {
            out.push(0x06);
            encode_escaped_bytes(out, b);
        }
        RdbValue::Uuid(u) => {
            out.push(0x07);
            out.extend_from_slice(u);
        }
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            out.push(0x08);
            let ordered = (*us) ^ i64::MIN;
            out.extend_from_slice(&ordered.to_be_bytes());
        }
        RdbValue::Vector(v) => {
            out.push(0x09);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            for &x in v {
                out.extend_from_slice(&ordered_f64(x as f64).to_be_bytes());
            }
        }
        RdbValue::Array(elems) => {
            out.push(0x0A);
            out.extend_from_slice(&(elems.len() as u32).to_be_bytes());
            for elem in elems {
                encode_order_value(out, elem);
            }
        }
    }
}

fn ordered_f64(v: f64) -> u64 {
    let bits = if v == 0.0 {
        0.0f64.to_bits()
    } else {
        v.to_bits()
    };
    if (bits >> 63) != 0 {
        !bits
    } else {
        bits ^ (1u64 << 63)
    }
}

fn encode_escaped_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        if b == 0x00 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
    out.push(0x00);
    out.push(0x00);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_preserving_keys_sort_signed_ints_floats_and_strings() {
        let ks: Vec<Vec<u8>> = [-100i64, -1, 0, 1, 42, 1000]
            .into_iter()
            .map(|v| encode_order_key(&[RdbValue::Int8(v)]))
            .collect();
        for w in ks.windows(2) {
            assert!(w[0] < w[1]);
        }

        let fs: Vec<Vec<u8>> = [-10.5f64, -0.1, 0.0, 0.5, 99.9]
            .into_iter()
            .map(|v| encode_order_key(&[RdbValue::Float8(v)]))
            .collect();
        for w in fs.windows(2) {
            assert!(w[0] < w[1]);
        }

        let ss: Vec<Vec<u8>> = ["a", "aa", "ab", "b"]
            .into_iter()
            .map(|s| encode_order_key(&[RdbValue::Text(s.into())]))
            .collect();
        for w in ss.windows(2) {
            assert!(w[0] < w[1]);
        }
    }
}
