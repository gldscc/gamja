//! Binary wire codecs for `/v1/state` (`contracts::StateStore`, commands `50..=55`).

use super::{Decoder, Encoder, MAX_MESSAGE, REQUEST_MAGIC, VERSION};
use contracts::{
    StateCondition, StateMutation, StatePage,
    state::{
        MAX_ATOMIC_STATE_BYTES, MAX_STATE_BATCH, MAX_STATE_BYTES, MAX_STATE_KEY_BYTES,
        MAX_STATE_MUTATIONS,
    },
};
use model::{ChunkId, Error, Result};

pub(crate) const PATH: &str = "/v1/state";

pub(crate) const CMD_LOAD: u8 = 50;
pub(crate) const CMD_SAVE: u8 = 51;
pub(crate) const CMD_REMOVE: u8 = 52;
pub(crate) const CMD_LIST: u8 = 53;
pub(crate) const CMD_APPLY: u8 = 54;
pub(crate) const CMD_READ_INLINE: u8 = 55;

pub(crate) const REQUEST_HEADER_BYTES: usize = 11;
/// Max bytes for `STATE_SAVE` header: 11B envelope + 4B key_len + 7936B key + 8B val_len.
pub(crate) const MAX_SAVE_HEADER_BYTES: usize = REQUEST_HEADER_BYTES + 4 + MAX_STATE_KEY_BYTES + 8;
/// Max bytes for a `STATE_APPLY` request (32 mutations * (key + metadata + 60 KiB) <= ~2.5 MiB).
pub(crate) const MAX_APPLY_BODY_BYTES: usize = 2 * 1024 * 1024 + 512 * 1024;
/// Max streamed bytes for a `STATE_LOAD` response (`1B tag + 8B len + 16 MiB`).
pub(crate) const MAX_LOAD_STREAM_BYTES: u64 = 1 + 8 + MAX_STATE_BYTES as u64;
/// Max streamed bytes for a `STATE_READ_INLINE` response (`128 * (1B + 4B + 60 KiB) + 4B`).
pub(crate) const MAX_READ_INLINE_STREAM_BYTES: u64 =
    4 + (MAX_STATE_BATCH as u64) * (5 + MAX_ATOMIC_STATE_BYTES as u64);

pub(crate) fn encode_state_key(out: &mut Vec<u8>, key: &str, allow_empty: bool) -> Result<()> {
    if (!allow_empty && key.is_empty()) || key.len() > MAX_STATE_KEY_BYTES {
        return Err(Error::InvalidArgument("invalid state record key".into()));
    }
    let key_len = model::binary::checked_u32_len(key.len(), "state record key")?;
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    Ok(())
}

pub(crate) fn decode_state_key(bytes: &[u8], pos: &mut usize, allow_empty: bool) -> Result<String> {
    let len = read_u32(bytes, pos)? as usize;
    if (!allow_empty && len == 0) || len > MAX_STATE_KEY_BYTES {
        return Err(Error::InvalidArgument("invalid state record key".into()));
    }
    let slice = take_slice(bytes, pos, len)?;
    let key = std::str::from_utf8(slice)
        .map_err(|_| Error::InvalidArgument("state key is not UTF-8".into()))?;
    Ok(key.to_owned())
}

pub(crate) fn encode_request_header(cmd: u8) -> [u8; REQUEST_HEADER_BYTES] {
    let mut header = [0u8; REQUEST_HEADER_BYTES];
    header[..8].copy_from_slice(REQUEST_MAGIC);
    header[8..10].copy_from_slice(&VERSION.to_le_bytes());
    header[10] = cmd;
    header
}

pub(crate) fn parse_request_header(header: &[u8; REQUEST_HEADER_BYTES]) -> Result<u8> {
    if &header[..8] != REQUEST_MAGIC || model::binary::read_u16_le(&header[8..10])? != VERSION {
        return Err(Error::InvalidArgument(
            "unsupported RPC request version".into(),
        ));
    }
    Ok(header[10])
}

pub(crate) fn encode_load_request(key: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(REQUEST_HEADER_BYTES + 4 + key.len());
    out.extend_from_slice(&encode_request_header(CMD_LOAD));
    encode_state_key(&mut out, key, false)?;
    Ok(out)
}

pub(crate) fn encode_save_prefix(key: &str, value_len: u64) -> Result<Vec<u8>> {
    if value_len > MAX_STATE_BYTES as u64 {
        return Err(Error::InvalidArgument(
            "protocol record exceeds configured bound".into(),
        ));
    }
    let mut out = Vec::with_capacity(REQUEST_HEADER_BYTES + 4 + key.len() + 8);
    out.extend_from_slice(&encode_request_header(CMD_SAVE));
    encode_state_key(&mut out, key, false)?;
    out.extend_from_slice(&value_len.to_le_bytes());
    Ok(out)
}

pub(crate) fn encode_remove_request(key: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(REQUEST_HEADER_BYTES + 4 + key.len());
    out.extend_from_slice(&encode_request_header(CMD_REMOVE));
    encode_state_key(&mut out, key, false)?;
    Ok(out)
}

pub(crate) fn encode_list_request(
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<u8>> {
    if limit == 0 || limit > MAX_STATE_BATCH {
        return Err(Error::InvalidArgument("invalid state listing batch".into()));
    }
    let mut out = Vec::with_capacity(REQUEST_HEADER_BYTES + 32 + prefix.len());
    out.extend_from_slice(&encode_request_header(CMD_LIST));
    encode_state_key(&mut out, prefix, true)?;
    match after {
        None => out.push(0),
        Some(cursor) => {
            out.push(1);
            encode_state_key(&mut out, cursor, false)?;
        }
    }
    let limit_u32 = model::binary::checked_u32_len(limit, "state list batch limit")?;
    out.extend_from_slice(&limit_u32.to_le_bytes());
    Ok(out)
}

pub(crate) fn decode_list_request(bytes: &[u8]) -> Result<(String, Option<String>, usize)> {
    let mut pos = REQUEST_HEADER_BYTES;
    let prefix = decode_state_key(bytes, &mut pos, true)?;
    let after = match read_u8(bytes, &mut pos)? {
        0 => None,
        1 => Some(decode_state_key(bytes, &mut pos, false)?),
        _ => {
            return Err(Error::InvalidArgument(
                "invalid state list cursor tag".into(),
            ));
        }
    };
    let limit = read_u32(bytes, &mut pos)? as usize;
    if limit == 0 || limit > MAX_STATE_BATCH {
        return Err(Error::InvalidArgument("invalid state listing batch".into()));
    }
    ensure_eof(bytes, pos)?;
    Ok((prefix, after, limit))
}

pub(crate) fn encode_list_response(page: &StatePage) -> Result<Vec<u8>> {
    if page.keys.len() > MAX_STATE_BATCH {
        return Err(Error::Corruption(
            "state page exceeds contract limit".into(),
        ));
    }
    let key_count = model::binary::checked_u32_len(page.keys.len(), "state page key count")?;
    let mut raw = Vec::with_capacity(128);
    raw.extend_from_slice(&key_count.to_le_bytes());
    for key in &page.keys {
        encode_state_key(&mut raw, key, true)?;
    }
    match &page.next_cursor {
        None => raw.push(0),
        Some(cursor) => {
            raw.push(1);
            encode_state_key(&mut raw, cursor, false)?;
        }
    }
    let mut enc = Encoder::response();
    if raw.len() > MAX_MESSAGE - 16 {
        return Err(Error::ResourceExhausted(
            "state list response exceeds RPC message limit".into(),
        ));
    }
    enc.u32(model::binary::checked_u32_len(
        raw.len(),
        "state list response",
    )?);
    let mut out = enc.finish()?;
    out.extend_from_slice(&raw);
    if out.len() > MAX_MESSAGE {
        return Err(Error::ResourceExhausted(
            "state list response exceeds RPC message limit".into(),
        ));
    }
    Ok(out)
}

pub(crate) fn decode_list_response(d: &mut Decoder<'_>) -> Result<StatePage> {
    let len = d.u32()? as usize;
    let raw = d.take(len)?;
    let mut pos = 0;
    let count = read_u32(raw, &mut pos)? as usize;
    if count > MAX_STATE_BATCH {
        return Err(Error::Corruption(
            "state page exceeds contract limit".into(),
        ));
    }
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        keys.push(decode_state_key(raw, &mut pos, true)?);
    }
    let next_cursor = match read_u8(raw, &mut pos)? {
        0 => None,
        1 => Some(decode_state_key(raw, &mut pos, false)?),
        _ => return Err(Error::Corruption("invalid state page cursor tag".into())),
    };
    ensure_eof(raw, pos).map_err(|_| Error::Corruption("trailing bytes in state page".into()))?;
    Ok(StatePage { keys, next_cursor })
}

pub(crate) fn encode_apply_request(changes: &[StateMutation]) -> Result<Vec<u8>> {
    if changes.is_empty() || changes.len() > MAX_STATE_MUTATIONS {
        return Err(Error::InvalidArgument(
            "invalid state mutation batch".into(),
        ));
    }
    let mut out = Vec::with_capacity(REQUEST_HEADER_BYTES + 64);
    out.extend_from_slice(&encode_request_header(CMD_APPLY));
    let change_count = model::binary::checked_u32_len(changes.len(), "state mutation count")?;
    out.extend_from_slice(&change_count.to_le_bytes());
    let mut value_bytes = 0usize;
    for change in changes {
        encode_state_key(&mut out, &change.key, false)?;
        match change.condition {
            StateCondition::Any => out.push(0),
            StateCondition::Missing => out.push(1),
            StateCondition::Revision(rev) => {
                out.push(2);
                out.extend_from_slice(&rev.0);
            }
        }
        match &change.value {
            None => out.push(0),
            Some(val) => {
                if val.len() > MAX_ATOMIC_STATE_BYTES {
                    return Err(Error::InvalidArgument(
                        "atomic state value exceeds 60 KiB".into(),
                    ));
                }
                value_bytes = value_bytes
                    .checked_add(val.len())
                    .ok_or(Error::InvalidArgument("state batch overflow".into()))?;
                if value_bytes > 2 * 1024 * 1024 {
                    return Err(Error::InvalidArgument(
                        "atomic state batch exceeds 2 MiB".into(),
                    ));
                }
                let val_len = model::binary::checked_u32_len(val.len(), "atomic state value")?;
                out.push(1);
                out.extend_from_slice(&val_len.to_le_bytes());
                out.extend_from_slice(val);
            }
        }
    }
    if out.len() > MAX_APPLY_BODY_BYTES {
        return Err(Error::InvalidArgument(
            "state apply request exceeds limit".into(),
        ));
    }
    Ok(out)
}

pub(crate) fn decode_apply_request(bytes: &[u8]) -> Result<Vec<StateMutation>> {
    let mut pos = REQUEST_HEADER_BYTES;
    let count = read_u32(bytes, &mut pos)? as usize;
    if count == 0 || count > MAX_STATE_MUTATIONS {
        return Err(Error::InvalidArgument(
            "invalid state mutation batch".into(),
        ));
    }
    let mut changes = Vec::with_capacity(count);
    let mut total_values = 0usize;
    for _ in 0..count {
        let key = decode_state_key(bytes, &mut pos, false)?;
        let condition = match read_u8(bytes, &mut pos)? {
            0 => StateCondition::Any,
            1 => StateCondition::Missing,
            2 => StateCondition::Revision(ChunkId(model::binary::read_bytes(take_slice(
                bytes, &mut pos, 32,
            )?)?)),
            _ => return Err(Error::InvalidArgument("invalid state condition tag".into())),
        };
        let value = match read_u8(bytes, &mut pos)? {
            0 => None,
            1 => {
                let len = read_u32(bytes, &mut pos)? as usize;
                if len > MAX_ATOMIC_STATE_BYTES {
                    return Err(Error::InvalidArgument(
                        "atomic state value exceeds 60 KiB".into(),
                    ));
                }
                total_values = total_values
                    .checked_add(len)
                    .ok_or(Error::InvalidArgument("state batch overflow".into()))?;
                if total_values > 2 * 1024 * 1024 {
                    return Err(Error::InvalidArgument(
                        "atomic state batch exceeds 2 MiB".into(),
                    ));
                }
                Some(take_slice(bytes, &mut pos, len)?.to_vec())
            }
            _ => return Err(Error::InvalidArgument("invalid state value tag".into())),
        };
        changes.push(StateMutation {
            key,
            condition,
            value,
        });
    }
    ensure_eof(bytes, pos)?;
    Ok(changes)
}

pub(crate) fn encode_read_inline_request(keys: &[&str]) -> Result<Vec<u8>> {
    if keys.is_empty() || keys.len() > MAX_STATE_BATCH {
        return Err(Error::InvalidArgument(
            "invalid state read_inline batch".into(),
        ));
    }
    let mut out = Vec::with_capacity(REQUEST_HEADER_BYTES + 4 + keys.len() * 32);
    out.extend_from_slice(&encode_request_header(CMD_READ_INLINE));
    let key_count = model::binary::checked_u32_len(keys.len(), "state read_inline key count")?;
    out.extend_from_slice(&key_count.to_le_bytes());
    for key in keys {
        encode_state_key(&mut out, key, false)?;
    }
    if out.len() > MAX_MESSAGE {
        return Err(Error::InvalidArgument(
            "state read_inline request exceeds limit".into(),
        ));
    }
    Ok(out)
}

pub(crate) fn decode_read_inline_request(bytes: &[u8]) -> Result<Vec<String>> {
    let mut pos = REQUEST_HEADER_BYTES;
    let count = read_u32(bytes, &mut pos)? as usize;
    if count == 0 || count > MAX_STATE_BATCH {
        return Err(Error::InvalidArgument(
            "invalid state read_inline batch".into(),
        ));
    }
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        keys.push(decode_state_key(bytes, &mut pos, false)?);
    }
    ensure_eof(bytes, pos)?;
    Ok(keys)
}

pub(crate) fn read_u8(bytes: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(take_slice(bytes, pos, 1)?[0])
}

pub(crate) fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32> {
    model::binary::read_u32_le(take_slice(bytes, pos, 4)?)
}

pub(crate) fn take_slice<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .ok_or(Error::InvalidArgument("state RPC field overflow".into()))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or(Error::InvalidArgument("truncated state RPC field".into()))?;
    *pos = end;
    Ok(slice)
}

pub(crate) fn ensure_eof(bytes: &[u8], pos: usize) -> Result<()> {
    if pos != bytes.len() {
        Err(Error::InvalidArgument("trailing state RPC bytes".into()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_state_key(raw: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + raw.len());
        let len = model::binary::checked_u32_len(raw.len(), "state key frame").unwrap();
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(raw);
        buf
    }

    #[test]
    fn decode_state_key_accepts_valid_utf8_and_rejects_invalid_utf8() {
        let mut encoded = Vec::new();
        encode_state_key(&mut encoded, "상태/키-감", false).unwrap();
        let mut pos = 0;
        assert_eq!(
            decode_state_key(&encoded, &mut pos, false).unwrap(),
            "상태/키-감"
        );
        assert_eq!(pos, encoded.len());

        let mut empty = Vec::new();
        encode_state_key(&mut empty, "", true).unwrap();
        let mut empty_pos = 0;
        assert_eq!(decode_state_key(&empty, &mut empty_pos, true).unwrap(), "");
        let mut empty_pos_err = 0;
        assert!(matches!(
            decode_state_key(&empty, &mut empty_pos_err, false),
            Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(
                "invalid state record key"
            )))
        ));

        for bad in [&[0xff, 0xfe][..], &[0xea, 0xb0][..], &[0x80][..]] {
            let framed = frame_state_key(bad);
            let mut bad_pos = 0;
            let err = decode_state_key(&framed, &mut bad_pos, false).unwrap_err();
            assert!(matches!(
                err,
                Error::InvalidArgument(std::borrow::Cow::Borrowed("state key is not UTF-8"))
            ));
        }
    }

    #[test]
    fn decode_read_inline_and_list_requests_reject_invalid_utf8_keys() {
        let mut inline_req = Vec::new();
        inline_req.extend_from_slice(&encode_request_header(CMD_READ_INLINE));
        inline_req.extend_from_slice(&1u32.to_le_bytes());
        inline_req.extend_from_slice(&frame_state_key(&[0xff, 0x80, 0xaf]));
        let err = decode_read_inline_request(&inline_req).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidArgument(std::borrow::Cow::Borrowed("state key is not UTF-8"))
        ));

        let mut list_req = Vec::new();
        list_req.extend_from_slice(&encode_request_header(CMD_LIST));
        list_req.extend_from_slice(&frame_state_key(&[0xf0, 0x28, 0x8c, 0xbc]));
        list_req.push(0);
        list_req.extend_from_slice(&10u32.to_le_bytes());
        let err = decode_list_request(&list_req).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidArgument(std::borrow::Cow::Borrowed("state key is not UTF-8"))
        ));
    }
}
