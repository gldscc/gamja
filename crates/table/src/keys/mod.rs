//! Order-preserving big-endian composite keys for `volume::Store` table storage.
//!
//! All keys share the `\x82tbl/` namespace prefix (disjoint from `\x80pool/`, `\x81pool/`,
//! `\x82pool/`, and `KV01` prefixes) and use prefix-free scalar encodings from
//! `contracts::table` so variable-length keys never collide on prefix boundaries.

mod hybrid;
mod table;
mod vector;

#[cfg(test)]
mod tests;

pub use hybrid::*;
pub use table::*;
pub use vector::*;

use contracts::table::{
    KeyScalar, MAX_NUMBER_EXPONENT, MAX_NUMBER_STR_BYTES, TABLE_KEY_PREFIX, TableId, TableKey,
    encode_canonical_number, item::ValidatedKeyScalar,
};
use model::{Error, Result};

const META_TAG: &[u8] = b"/meta/";

#[derive(Clone, Copy, Debug)]
pub(crate) enum ColdManifestKind {
    Dense,
    Sparse,
}

impl ColdManifestKind {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::Dense => b"spfresh_cold/",
            Self::Sparse => b"sparse_cold/",
        }
    }

    pub(crate) fn prefix(self, table_id: TableId) -> Result<Vec<u8>> {
        meta_key(table_id, self.tag())
    }

    fn key(self, table_id: TableId, index_id: u32) -> Result<Vec<u8>> {
        let index = format!("{index_id:08x}");
        let mut key = table_header(table_id, &[META_TAG, self.tag()], index.len())?;
        key.extend_from_slice(index.as_bytes());
        Ok(key)
    }

    pub(crate) fn from_key(key: &[u8]) -> Option<Self> {
        if !key.starts_with(TABLE_KEY_PREFIX) {
            return None;
        }
        let suffix = key.get(TABLE_HEADER_LEN..)?.strip_prefix(META_TAG)?;
        [Self::Dense, Self::Sparse].into_iter().find(|kind| {
            suffix
                .strip_prefix(kind.tag())
                .is_some_and(|index| index.len() == 8 && index.iter().all(u8::is_ascii_hexdigit))
        })
    }
}
const TABLE_HEADER_LEN: usize = TABLE_KEY_PREFIX.len() + size_of::<u64>();

/// Derives a deterministic 32-bit index identifier from an index name.
pub fn deterministic_index_id(name: &str) -> u32 {
    let digest = blake3::hash(name.as_bytes());
    let bytes = digest.as_bytes();
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Computes the exclusive lexicographical upper bound for all keys starting with `prefix`.
pub use branch::keys::prefix_end;

fn check_key_len(len: usize) -> Result<()> {
    if len > volume::tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "encoded table key exceeds volume max key bytes".into(),
        ));
    }
    Ok(())
}

fn key_header(table_id: u64, parts: &[&[u8]], capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(TABLE_KEY_PREFIX);
    out.extend_from_slice(&table_id.to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn table_header(table_id: TableId, parts: &[&[u8]], suffix_len: usize) -> Result<Vec<u8>> {
    table_id.validate()?;
    let len = TABLE_HEADER_LEN + parts.iter().map(|part| part.len()).sum::<usize>() + suffix_len;
    check_key_len(len)?;
    Ok(key_header(table_id.get(), parts, len))
}

fn indexed_header(
    table_id: TableId,
    parts: &[&[u8]],
    index_id: u32,
    suffix_len: usize,
) -> Result<Vec<u8>> {
    let index_id = index_id.to_be_bytes();
    let mut out = table_header(table_id, parts, index_id.len() + 1 + suffix_len)?;
    out.extend_from_slice(&index_id);
    out.push(b'/');
    Ok(out)
}

fn indexed_pk_prefix(
    table_id: TableId,
    tag: &[u8],
    index_id: u32,
    pk: &ValidatedKeyScalar<'_>,
) -> Result<Vec<u8>> {
    let pk_ord = pk.encode_order_key();
    let mut out = indexed_header(table_id, &[tag], index_id, pk_ord.len() + 1)?;
    out.extend_from_slice(&pk_ord);
    out.push(b'/');
    Ok(out)
}

fn indexed_u32_key(
    table_id: TableId,
    parts: &[&[u8]],
    index_id: u32,
    suffix: u32,
) -> Result<Vec<u8>> {
    let suffix = suffix.to_be_bytes();
    let mut out = indexed_header(table_id, parts, index_id, suffix.len())?;
    out.extend_from_slice(&suffix);
    Ok(out)
}

fn decode_fixed_suffix<T>(
    raw: &[u8],
    prefix: &[u8],
    field: &str,
    read: fn(&[u8]) -> Result<T>,
) -> Result<T> {
    let suffix = raw
        .strip_prefix(prefix)
        .ok_or_else(|| Error::corruption(format!("{field} prefix mismatch")))?;
    read(suffix).map_err(|_| Error::corruption(format!("invalid {field} length")))
}

/// Returns the table root prefix `\x82tbl/<table_id_be>`.
pub fn table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[], 0)
}

/// Returns the global metadata prefix `\x82tbl/<0u64_be>/meta/` (reserved outside valid user `TableId`s).
pub fn global_meta_prefix() -> Vec<u8> {
    key_header(0, &[META_TAG], TABLE_HEADER_LEN + META_TAG.len())
}

/// Builds a global metadata key `\x82tbl/<0u64_be>/meta/<suffix>`.
pub fn global_meta_key(suffix: &[u8]) -> Result<Vec<u8>> {
    let len = TABLE_HEADER_LEN + META_TAG.len() + suffix.len();
    check_key_len(len)?;
    Ok(key_header(0, &[META_TAG, suffix], len))
}

/// Returns `\x82tbl/<table_id_be>/meta/`.
pub fn meta_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[META_TAG], 0)
}

/// Builds `\x82tbl/<table_id_be>/meta/<suffix>`.
pub fn meta_key(table_id: TableId, suffix: &[u8]) -> Result<Vec<u8>> {
    table_header(table_id, &[META_TAG, suffix], 0)
}

/// Encodes a `String` or `Binary` `KeyScalar` without its trailing terminator for `begins_with` scans.
pub fn encode_scalar_prefix(scalar: &KeyScalar) -> Result<Vec<u8>> {
    let validated = scalar.validated()?;
    match scalar {
        KeyScalar::String(_) | KeyScalar::Binary(_) => {
            let mut encoded = validated.encode_order_key();
            if encoded.len() < 3 || !encoded.ends_with(&[0x00, 0x00]) {
                return Err(Error::Corruption(
                    "unexpected escaped scalar terminator".into(),
                ));
            }
            encoded.truncate(encoded.len() - 2);
            Ok(encoded)
        }
        KeyScalar::Number(_) => Err(Error::InvalidArgument(
            "begins_with prefix is only supported for String and Binary keys".into(),
        )),
    }
}

/// Decodes one order-encoded `KeyScalar` from `input`, returning `(scalar, remaining_bytes)`.
pub fn decode_order_key(input: &[u8]) -> Result<(KeyScalar, &[u8])> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| Error::Corruption("empty order-encoded key scalar".into()))?;
    match tag {
        0x10 => {
            let (raw, rem) = decode_escaped_bytes(rest)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::Corruption("invalid UTF-8 in encoded string key".into()))?;
            Ok((KeyScalar::String(s), rem))
        }
        0x20 => {
            let (num, rem) = decode_order_number(rest)?;
            Ok((KeyScalar::Number(num), rem))
        }
        0x30 => {
            let (raw, rem) = decode_escaped_bytes(rest)?;
            Ok((KeyScalar::Binary(raw), rem))
        }
        _ => Err(Error::Corruption(
            format!("unknown key scalar tag {tag:#x}").into(),
        )),
    }
}

pub(super) fn decode_pk_slash_sk(rest: &[u8]) -> Result<TableKey> {
    let (pk, rest) = decode_order_key(rest)?;
    let rest = rest
        .strip_prefix(b"/")
        .ok_or_else(|| Error::Corruption("key missing pk/sk separator".into()))?;
    let sk = if rest.is_empty() {
        None
    } else {
        let (sk_val, rem) = decode_order_key(rest)?;
        if !rem.is_empty() {
            return Err(Error::Corruption("trailing bytes after sort key".into()));
        }
        Some(sk_val)
    };
    let key = TableKey { pk, sk };
    key.validate()?;
    Ok(key)
}

fn decode_escaped_bytes(input: &[u8]) -> Result<(Vec<u8>, &[u8])> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < input.len() {
        let b = input[idx];
        if b == 0x00 {
            let next = *input
                .get(idx + 1)
                .ok_or_else(|| Error::Corruption("truncated escaped scalar terminator".into()))?;
            if next == 0x00 {
                return Ok((out, &input[idx + 2..]));
            } else if next == 0xFF {
                out.push(0x00);
                idx += 2;
            } else {
                return Err(Error::Corruption("invalid escaped zero sequence".into()));
            }
        } else {
            out.push(b);
            idx += 1;
        }
    }
    Err(Error::Corruption("unterminated escaped scalar".into()))
}

fn decode_order_number(input: &[u8]) -> Result<(String, &[u8])> {
    let (&sign_tag, rest) = input
        .split_first()
        .ok_or_else(|| Error::Corruption("truncated encoded number".into()))?;
    if sign_tag == 0x02 {
        return Ok(("0".to_owned(), rest));
    }
    let (negative, term, xor_mask) = match sign_tag {
        0x01 => (true, 0xFFu8, 0xFFu8),
        0x03 => (false, 0x00u8, 0x00u8),
        _ => return Err(Error::Corruption("invalid encoded number sign tag".into())),
    };
    if rest.len() < 6 {
        return Err(Error::Corruption("truncated encoded number payload".into()));
    }
    let exp_bytes = [
        rest[0] ^ xor_mask,
        rest[1] ^ xor_mask,
        rest[2] ^ xor_mask,
        rest[3] ^ xor_mask,
    ];
    let exp = (u32::from_be_bytes(exp_bytes) ^ 0x8000_0000) as i32;
    if !(-MAX_NUMBER_EXPONENT..=MAX_NUMBER_EXPONENT).contains(&exp) {
        return Err(Error::Corruption(
            "decoded number exponent out of bounds".into(),
        ));
    }
    let mut idx = 4usize;
    let mut digits = Vec::new();
    while idx < rest.len() {
        let b = rest[idx];
        if b == term {
            if digits.is_empty() {
                return Err(Error::Corruption("empty encoded number digits".into()));
            }
            let rendered = format_canonical_number(negative, exp, &digits)?;
            return Ok((rendered, &rest[idx + 1..]));
        }
        let d = b ^ xor_mask;
        if !d.is_ascii_digit() {
            return Err(Error::Corruption("invalid encoded number digit".into()));
        }
        digits.push(d);
        idx += 1;
    }
    Err(Error::Corruption("unterminated encoded number".into()))
}

fn format_canonical_number(negative: bool, exp: i32, digits: &[u8]) -> Result<String> {
    if digits.len() > MAX_NUMBER_STR_BYTES {
        return Err(Error::Corruption(
            "decoded number exceeds max length".into(),
        ));
    }
    let sign = if negative { "-" } else { "" };
    let digits_str = std::str::from_utf8(digits)
        .map_err(|_| Error::Corruption("non-UTF8 digits in number".into()))?;
    let mut out = if exp > 0 && (exp as usize) == digits.len() {
        format!("{sign}{digits_str}")
    } else if exp > 0 && (exp as usize) < digits.len() {
        let split = exp as usize;
        format!("{sign}{}.{}", &digits_str[..split], &digits_str[split..])
    } else if exp <= 0 && ((-exp) as usize) + digits.len() + 2 + sign.len() <= MAX_NUMBER_STR_BYTES
    {
        let zeros = "0".repeat((-exp) as usize);
        format!("{sign}0.{zeros}{digits_str}")
    } else if digits.len() == 1 {
        format!("{sign}{digits_str}e{}", exp - 1)
    } else {
        format!(
            "{sign}{}.{}e{}",
            &digits_str[..1],
            &digits_str[1..],
            exp - 1
        )
    };
    if out.len() > MAX_NUMBER_STR_BYTES {
        out = format!("{sign}0.{digits_str}e{exp}");
    }
    // Verify canonical roundtrip via contracts::table::encode_canonical_number.
    let mut check = Vec::new();
    encode_canonical_number(&out, &mut check)?;
    Ok(out)
}
