//! Embedded `RingWal` backend adapter for [`super::overlay_wal::OverlayWal`].

use super::{delta_overlay::KvOp, overlay_wal::decode_wal_ops_each};
use crate::{Error, Result, block_container::RingWal};
use model::binary::{checked_u32_len, read_u32_le};

pub(super) fn replay_ring_each<F>(ring: &RingWal, mut on_op: F) -> Result<u64>
where
    F: FnMut(&[u8], Option<&[u8]>) -> Result<()>,
{
    let mut last_seq = ring.checkpoint_seq();
    ring.replay_each(|seq, payload| {
        if payload.len() < 4 {
            return Err(Error::Corruption(
                "truncated embedded overlay WAL frame".into(),
            ));
        }
        let op_count = read_u32_le(&payload[..4])? as usize;
        decode_wal_ops_each(&payload[4..], op_count, &mut on_op)?;
        last_seq = seq;
        Ok(())
    })?;
    Ok(last_seq)
}

pub(super) fn encode_ring_ops<'a, I>(
    buf: &mut Vec<u8>,
    ops: I,
    op_count: u32,
    body_len: usize,
) -> Result<()>
where
    I: IntoIterator<Item = KvOp<'a>>,
{
    buf.clear();
    buf.reserve(4 + body_len);
    buf.extend_from_slice(&op_count.to_le_bytes());
    for op in ops {
        match op {
            KvOp::Put(key, value) => {
                let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                let val_len = checked_u32_len(value.len(), "overlay_wal_value")?;
                buf.push(1);
                buf.extend_from_slice(&key_len.to_le_bytes());
                buf.extend_from_slice(key);
                buf.extend_from_slice(&val_len.to_le_bytes());
                buf.extend_from_slice(value);
            }
            KvOp::Delete(key) => {
                let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                buf.push(0);
                buf.extend_from_slice(&key_len.to_le_bytes());
                buf.extend_from_slice(key);
            }
        }
    }
    debug_assert_eq!(buf.len(), 4 + body_len);
    Ok(())
}
