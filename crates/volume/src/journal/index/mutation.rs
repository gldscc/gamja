use super::{Extent, MAX_MUTATION_BYTES, Record, corrupt};
use crate::{Error, Result, Store, budget::MemoryLease};

pub(super) const MAX_KEY: usize = MAX_MUTATION_BYTES - 1;
pub(super) const PUT: u8 = 1;
pub(super) const DELETE: u8 = 2;
const PUT_PAIR: u8 = 3;
const PAIR_HEADER: usize = 2 + 8 + 2 * 32;

type Mutation<'a> = (&'a [u8], Option<Extent>);

pub(super) fn validate_key(key: &[u8]) -> Result<()> {
    if key.is_empty() || key.len() > MAX_KEY {
        return Err(Error::InvalidArgument(
            "shard index key outside publication bound",
        ));
    }
    Ok(())
}

pub(super) fn encode_pair(
    store: &Store,
    [(first_key, first), (second_key, second)]: [(&[u8], &[u8]); 2],
) -> Result<(Vec<u8>, MemoryLease)> {
    validate_key(first_key)?;
    validate_key(second_key)?;
    let size = 1 + PAIR_HEADER + first_key.len() + second_key.len();
    let max_value = store.limits().max_transfer_bytes;
    if size > MAX_MUTATION_BYTES
        || first_key == second_key
        || first.is_empty()
        || second.is_empty()
        || first.len() > max_value
        || second.len() > max_value
    {
        return Err(Error::InvalidArgument("invalid paired index mutation"));
    }
    let memory = store.reserve_memory(size)?;
    let mut bytes = Vec::with_capacity(size);
    bytes.push(PUT_PAIR);
    bytes.extend((first_key.len() as u16).to_be_bytes());
    bytes.extend((first.len() as u64).to_be_bytes());
    bytes.extend(blake3::hash(first).as_bytes());
    bytes.extend(blake3::hash(second).as_bytes());
    bytes.extend(first_key);
    bytes.extend(second_key);
    Ok((bytes, memory))
}

pub(super) fn decode(record: &Record) -> Result<[Option<Mutation<'_>>; 2]> {
    let Some((&tag, body)) = record.mutation().split_first() else {
        return Err(corrupt("index mutation has no tag"));
    };
    if tag == PUT_PAIR {
        return decode_pair(record, body).map(|[a, b]| [Some(a), Some(b)]);
    }
    validate_key(body).map_err(|_| corrupt("invalid journal index key"))?;
    match tag {
        PUT => Ok([Some((body, Some(record.extent()))), None]),
        DELETE if record.payload_bytes() == 0 => Ok([Some((body, None)), None]),
        _ => Err(corrupt("invalid index mutation")),
    }
}

fn decode_pair<'a>(record: &Record, mutation: &'a [u8]) -> Result<[Mutation<'a>; 2]> {
    let (header, keys) = mutation
        .split_at_checked(PAIR_HEADER)
        .ok_or_else(|| corrupt("truncated paired index mutation"))?;
    let key_len = u16::from_be_bytes(header[..2].try_into().unwrap()) as usize;
    let first_len = u64::from_be_bytes(header[2..10].try_into().unwrap());
    let (first, second) = keys
        .split_at_checked(key_len)
        .ok_or_else(|| corrupt("invalid paired index key length"))?;
    let whole = record.extent();
    if record.framed
        || first_len == 0
        || first_len >= whole.bytes
        || first == second
        || validate_key(first).is_err()
        || validate_key(second).is_err()
    {
        return Err(corrupt("invalid paired index record"));
    }
    let second_offset = whole
        .offset
        .checked_add(first_len)
        .ok_or_else(|| corrupt("invalid paired index extent"))?;
    Ok([
        (
            first,
            Some(Extent {
                bytes: first_len,
                hash: header[10..42].try_into().unwrap(),
                ..whole
            }),
        ),
        (
            second,
            Some(Extent {
                offset: second_offset,
                bytes: whole.bytes - first_len,
                hash: header[42..].try_into().unwrap(),
                ..whole
            }),
        ),
    ])
}
