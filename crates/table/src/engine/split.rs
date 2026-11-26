//! Partition split primitives: median key sampling, self-contained snapshot export/import, and epoch sealing.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{SplitFenceState, corrupt, decode_item_bytes, decode_row_from_snapshot},
        projection::{apply_item_transition, load_schema_tx, load_split_state_tx},
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{
    Item, MAX_WIRE_FRAME_BYTES, TableId, TableKey, TableSchema, decode_table_schema,
    encode_item_into, encode_table_schema,
};
use model::{Error, Result};

const SPLIT_SNAP_MAGIC: &[u8; 6] = b"GJSPL1";
const MAX_MEDIAN_SAMPLE_KEYS: usize = 16_384;
const MAX_SPLIT_SNAPSHOT_BYTES: usize = MAX_WIRE_FRAME_BYTES;

impl TableEngine {
    /// Samples distinct encoded partition keys in `[start_pk, end_pk)` and returns the median
    /// encoded `pk_ord` boundary (or `None` if fewer than 2 distinct PKs exist in the range).
    pub fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let (range_start, range_end) = row_pk_bounds(table_id, start_pk, end_pk)?;

        let mut distinct_pks: Vec<Vec<u8>> = Vec::new();
        scan_snapshot_range(
            &snap,
            &range_start,
            range_end.as_deref(),
            None,
            true,
            |k, _v| {
                let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(table_id, k)?;
                if distinct_pks.last().map(Vec::as_slice) != Some(pk_ord) {
                    distinct_pks.push(pk_ord.to_vec());
                    if distinct_pks.len() >= MAX_MEDIAN_SAMPLE_KEYS {
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;

        if distinct_pks.len() < 2 {
            return Ok(None);
        }
        let mid = distinct_pks.len() / 2;
        Ok(Some(distinct_pks.swap_remove(mid)))
    }

    /// Exports a self-contained binary snapshot (`GJSPL1`) of `TableSchema` and all rows in
    /// `[start_pk, end_pk)` at an immutable `volume::Snapshot`, bounded to 8 MiB.
    pub fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let split_key = keys::meta_key(table_id, b"split_state")?;
        let fence = match snap.get(&split_key)? {
            Some(raw) => SplitFenceState::decode(&raw)?,
            None => SplitFenceState::default(),
        };
        let (range_start, range_end) = row_pk_bounds(table_id, start_pk, end_pk)?;
        let (mut out, row_count_pos) =
            begin_split_snapshot(&schema, fence.epoch, start_pk, end_pk)?;
        let mut row_count = 0u32;
        scan_snapshot_range(
            &snap,
            &range_start,
            range_end.as_deref(),
            None,
            true,
            |k, v| {
                let key = keys::decode_row_key(table_id, k)?;
                let item = decode_row_from_snapshot(&snap, v)?;
                append_split_snapshot_row(&mut out, &key, &item)?;
                row_count = row_count.checked_add(1).ok_or_else(|| {
                    Error::InvalidArgument("split snapshot row count exceeds u32")
                })?;
                if out.len() > MAX_SPLIT_SNAPSHOT_BYTES {
                    return Err(Error::ResourceExhausted(
                        "split range snapshot exceeds 8 MiB bound".into(),
                    ));
                }
                Ok(true)
            },
        )?;
        out[row_count_pos..row_count_pos + 4].copy_from_slice(&row_count.to_be_bytes());
        Ok(out)
    }

    /// Imports a `GJSPL1` range snapshot into this `TableEngine`, registering the schema if needed
    /// and atomically projecting Primary rows + LSIs + TTL + `vec_delta` in bounded batches.
    pub fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        let parsed = decode_split_snapshot(bytes)?;
        let table_id = parsed.schema.id;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::SplitImport,
        };
        self.bridge.before_write(&ctx)?;

        if let Ok(existing) = self.get_table_schema(table_id) {
            if existing.key_schema != parsed.schema.key_schema {
                return Err(Error::Conflict(
                    "import snapshot schema conflicts with existing table schema".into(),
                ));
            }
        } else {
            self.create_table(&parsed.schema)?;
        }

        let new_fence = SplitFenceState {
            epoch: parsed.epoch.max(1),
            start_pk: parsed.start_pk,
            end_pk: parsed.end_pk,
            sealed: false,
        };
        let encoded_fence = new_fence.encode()?;
        let split_key = keys::meta_key(table_id, b"split_state")?;
        self.execute_write_tx(table_id, &ctx, |tx| {
            tx.put(&split_key, &encoded_fence)?;
            Ok(())
        })?;

        let total = parsed.rows.len();
        let max_batch_rows = (self.store.limits().write_limit().operations / 12).clamp(1, 64);
        let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut idx = 0usize;
        while idx < total {
            let next_idx = self.execute_write_tx(table_id, &ctx, |tx| {
                let schema = load_schema_tx(tx, table_id)?;
                let now_ms = (self.now_ms)();
                let mut cur = idx;
                while cur < total {
                    let (key, item) = &parsed.rows[cur];
                    let existing = crate::engine::projection::load_row_tx(tx, table_id, key)?;
                    let (old_item, old_bytes) = match existing {
                        Some((doc, len)) => (Some(doc), len),
                        None => (None, 0),
                    };
                    apply_item_transition(
                        tx,
                        &schema,
                        self.default_partition_id,
                        key,
                        old_item.as_ref(),
                        old_bytes,
                        Some(item),
                        now_ms,
                        false,
                    )?;
                    cur += 1;
                    if cur - idx >= max_batch_rows
                        || tx.staged_len() >= max_ops
                        || tx.estimated_tkv1_bytes() >= max_bytes
                    {
                        break;
                    }
                }
                Ok(cur)
            })?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            idx = next_idx;
        }
        Ok(total)
    }

    /// Advances the partition split epoch for `table_id` and restricts active writes to
    /// `[start_pk, end_pk)`. Out-of-range writes fail with `Error::Conflict`.
    pub fn seal_split_range(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        if let Some(end) = end_pk
            && start_pk >= end
        {
            return Err(Error::InvalidArgument(
                "split range start_pk must be strictly less than end_pk",
            ));
        }
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::SplitSeal,
        };
        self.bridge.before_write(&ctx)?;
        let new_epoch = self.execute_write_tx(table_id, &ctx, |tx| {
            let _schema = load_schema_tx(tx, table_id)?;
            let mut fence = load_split_state_tx(tx, table_id)?;
            fence.epoch = fence.epoch.saturating_add(1);
            fence.start_pk = start_pk.to_vec();
            fence.end_pk = end_pk.map(<[u8]>::to_vec);
            fence.sealed = false;
            let key = keys::meta_key(table_id, b"split_state")?;
            tx.put(&key, &fence.encode()?)?;
            Ok(fence.epoch)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(new_epoch)
    }

    /// Returns the current persisted `SplitFenceState` for `table_id`.
    pub fn split_state(&self, table_id: TableId) -> Result<SplitFenceState> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let key = keys::meta_key(table_id, b"split_state")?;
        match snap.get(&key)? {
            Some(raw) => SplitFenceState::decode(&raw),
            None => Ok(SplitFenceState::default()),
        }
    }
}

fn row_pk_bounds(
    table_id: TableId,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let prefix = keys::row_prefix(table_id)?;
    let mut start = prefix.clone();
    start.extend_from_slice(start_pk);
    let end = match end_pk {
        Some(epk) => {
            let mut bound = prefix;
            bound.extend_from_slice(epk);
            Some(bound)
        }
        None => keys::prefix_end(&prefix),
    };
    Ok((start, end))
}

struct DecodedSplitSnapshot {
    schema: TableSchema,
    epoch: u64,
    start_pk: Vec<u8>,
    end_pk: Option<Vec<u8>>,
    rows: Vec<(TableKey, Item)>,
}

fn begin_split_snapshot(
    schema: &TableSchema,
    epoch: u64,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
) -> Result<(Vec<u8>, usize)> {
    let schema_bytes = encode_table_schema(schema)?;
    let schema_len = u32::try_from(schema_bytes.len())
        .map_err(|_| Error::InvalidArgument("schema exceeds u32"))?;
    let start_len = u16::try_from(start_pk.len())
        .map_err(|_| Error::InvalidArgument("start_pk exceeds u16"))?;

    let mut out = Vec::with_capacity(64 + schema_bytes.len());
    out.extend_from_slice(SPLIT_SNAP_MAGIC);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&schema_len.to_be_bytes());
    out.extend_from_slice(&schema_bytes);
    out.extend_from_slice(&start_len.to_be_bytes());
    out.extend_from_slice(start_pk);
    match end_pk {
        None => out.push(0),
        Some(end) => {
            out.push(1);
            let end_len = u16::try_from(end.len())
                .map_err(|_| Error::InvalidArgument("end_pk exceeds u16"))?;
            out.extend_from_slice(&end_len.to_be_bytes());
            out.extend_from_slice(end);
        }
    }
    let row_count_pos = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());
    if out.len() > MAX_SPLIT_SNAPSHOT_BYTES {
        return Err(Error::ResourceExhausted(
            "split range snapshot header exceeds 8 MiB bound".into(),
        ));
    }
    Ok((out, row_count_pos))
}

fn append_split_snapshot_row(out: &mut Vec<u8>, key: &TableKey, item: &Item) -> Result<()> {
    let pk_ord = key.pk.encode_order_key()?;
    let pk_len =
        u16::try_from(pk_ord.len()).map_err(|_| Error::InvalidArgument("pk exceeds u16"))?;
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&pk_ord);
    match &key.sk {
        None => out.push(0),
        Some(sk) => {
            out.push(1);
            let sk_ord = sk.encode_order_key()?;
            let sk_len = u16::try_from(sk_ord.len())
                .map_err(|_| Error::InvalidArgument("sk exceeds u16"))?;
            out.extend_from_slice(&sk_len.to_be_bytes());
            out.extend_from_slice(&sk_ord);
        }
    }
    let len_pos = out.len();
    out.extend_from_slice(&[0u8; 4]);
    let item_start = out.len();
    encode_item_into(item, out)?;
    let item_len = u32::try_from(out.len() - item_start)
        .map_err(|_| Error::InvalidArgument("item exceeds u32"))?;
    out[len_pos..len_pos + 4].copy_from_slice(&item_len.to_be_bytes());
    Ok(())
}

fn decode_split_snapshot(bytes: &[u8]) -> Result<DecodedSplitSnapshot> {
    if bytes.len() > MAX_SPLIT_SNAPSHOT_BYTES {
        return Err(corrupt("split snapshot exceeds 8 MiB limit"));
    }
    if bytes.len() < 18 || &bytes[..6] != SPLIT_SNAP_MAGIC {
        return Err(corrupt("invalid split snapshot magic"));
    }
    let epoch = u64::from_be_bytes(bytes[6..14].try_into().unwrap());
    let schema_len = u32::from_be_bytes(bytes[14..18].try_into().unwrap()) as usize;
    let mut pos = 18usize;
    if pos + schema_len + 2 > bytes.len() {
        return Err(corrupt("truncated split snapshot schema"));
    }
    let schema = decode_table_schema(&bytes[pos..pos + schema_len])?;
    pos += schema_len;
    let start_len = u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    if pos + start_len + 1 > bytes.len() {
        return Err(corrupt("truncated split snapshot start_pk"));
    }
    let start_pk = bytes[pos..pos + start_len].to_vec();
    pos += start_len;
    let has_end = bytes[pos];
    pos += 1;
    let end_pk = match has_end {
        0 => None,
        1 => {
            if pos + 2 > bytes.len() {
                return Err(corrupt("truncated split snapshot end_pk len"));
            }
            let end_len = u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + end_len > bytes.len() {
                return Err(corrupt("truncated split snapshot end_pk"));
            }
            let e = bytes[pos..pos + end_len].to_vec();
            pos += end_len;
            Some(e)
        }
        _ => return Err(corrupt("invalid split snapshot end flag")),
    };
    if pos + 4 > bytes.len() {
        return Err(corrupt("truncated split snapshot row count"));
    }
    let row_count = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut rows = Vec::with_capacity(row_count.min(4096));
    for _ in 0..row_count {
        if pos + 2 > bytes.len() {
            return Err(corrupt("truncated split row pk len"));
        }
        let pk_len = u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + pk_len + 1 > bytes.len() {
            return Err(corrupt("truncated split row pk"));
        }
        let (pk, rem) = keys::decode_order_key(&bytes[pos..pos + pk_len])?;
        if !rem.is_empty() {
            return Err(corrupt("trailing bytes in split row pk"));
        }
        pos += pk_len;
        let has_sk = bytes[pos];
        pos += 1;
        let sk = match has_sk {
            0 => None,
            1 => {
                if pos + 2 > bytes.len() {
                    return Err(corrupt("truncated split row sk len"));
                }
                let sk_len = u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
                pos += 2;
                if pos + sk_len > bytes.len() {
                    return Err(corrupt("truncated split row sk"));
                }
                let (sk_val, rem) = keys::decode_order_key(&bytes[pos..pos + sk_len])?;
                if !rem.is_empty() {
                    return Err(corrupt("trailing bytes in split row sk"));
                }
                pos += sk_len;
                Some(sk_val)
            }
            _ => return Err(corrupt("invalid split row sk flag")),
        };
        if pos + 4 > bytes.len() {
            return Err(corrupt("truncated split row item len"));
        }
        let item_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + item_len > bytes.len() {
            return Err(corrupt("truncated split row item"));
        }
        let item = decode_item_bytes(&bytes[pos..pos + item_len])?;
        pos += item_len;
        rows.push((TableKey { pk, sk }, item));
    }
    if pos != bytes.len() {
        return Err(corrupt("trailing bytes in split snapshot"));
    }
    Ok(DecodedSplitSnapshot {
        schema,
        epoch,
        start_pk,
        end_pk,
        rows,
    })
}
