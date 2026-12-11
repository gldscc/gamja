//! Durable per-partition stream generation bounds and preserved view types.

use crate::{
    engine::{
        cdc_gate::{is_cdc_stream_expired, read_u64_meta_tx},
        store_io::scan_snapshot_range,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    MAX_STREAM_GENERATIONS, StreamGeneration, StreamSpecification, StreamViewType, TableId,
    TableSchema,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, decode_sealed_frame,
        encode_sealed_frame,
    },
};
use volume::Snapshot;

pub(crate) const STREAM_GENS_META: &[u8] = b"stream_gens";
const STREAM_GENS_VERSION: u16 = 1;
const INVALID_CDC_SEQ: &str = "invalid cdc_seq metadata";

/// Durable per-partition stream generation record with disablement timestamp for retention pruning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredStreamGeneration {
    pub generation: StreamGeneration,
    pub disabled_at_ms: Option<u64>,
}

impl StoredStreamGeneration {
    fn validate(&self) -> Result<()> {
        self.generation.validate()?;
        if self.generation.enabled != self.disabled_at_ms.is_none() {
            return Err(Error::corruption(
                "stream generation enabled flag disagrees with disabled_at_ms",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StreamGenerationsPayload(Vec<StoredStreamGeneration>);

impl Encode for StreamGenerationsPayload {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        if self.0.len() > MAX_STREAM_GENERATIONS {
            return Err(Error::InvalidArgument(
                "stream generations exceed maximum bound".into(),
            ));
        }
        w.write_u32_be(
            u32::try_from(self.0.len())
                .map_err(|_| Error::InvalidArgument("stream generations count overflow".into()))?,
        );
        for entry in &self.0 {
            entry.validate()?;
            w.write_u64_be(entry.generation.label_ms);
            w.write_u8(entry.generation.view_type.to_tag());
            w.write_u8(u8::from(entry.generation.enabled));
            w.write_u64_be(entry.generation.activation_seq);
            match entry.generation.closure_seq {
                Some(seq) => {
                    w.write_u8(1);
                    w.write_u64_be(seq);
                }
                None => w.write_u8(0),
            }
            match entry.disabled_at_ms {
                Some(ts) => {
                    w.write_u8(1);
                    w.write_u64_be(ts);
                }
                None => w.write_u8(0),
            }
        }
        Ok(())
    }
}

impl Decode for StreamGenerationsPayload {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let count = r.read_u32_be()? as usize;
        if count > MAX_STREAM_GENERATIONS {
            return Err(Error::corruption("stream generations count exceeds cap"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let label_ms = r.read_u64_be()?;
            let view_type = StreamViewType::from_tag(r.read_u8()?)?;
            let enabled = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::corruption("invalid stream generation enabled flag")),
            };
            let activation_seq = r.read_u64_be()?;
            let closure_seq = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u64_be()?),
                _ => return Err(Error::corruption("invalid stream closure_seq option tag")),
            };
            let disabled_at_ms = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u64_be()?),
                _ => {
                    return Err(Error::corruption(
                        "invalid stream disabled_at_ms option tag",
                    ));
                }
            };
            let entry = StoredStreamGeneration {
                generation: StreamGeneration {
                    label_ms,
                    view_type,
                    enabled,
                    activation_seq,
                    closure_seq,
                },
                disabled_at_ms,
            };
            entry.validate()?;
            entries.push(entry);
        }
        Ok(Self(entries))
    }
}

pub(crate) fn encode_stream_generations(entries: &[StoredStreamGeneration]) -> Result<Vec<u8>> {
    let payload = StreamGenerationsPayload(entries.to_vec());
    encode_sealed_frame(
        Magic::TableStreamGenerations.as_bytes(),
        STREAM_GENS_VERSION,
        Endian::Big,
        4 + entries.len() * 36,
        &payload,
    )
}

pub(crate) fn decode_stream_generations(raw: &[u8]) -> Result<Vec<StoredStreamGeneration>> {
    let payload: StreamGenerationsPayload = decode_sealed_frame(
        raw,
        Magic::TableStreamGenerations.as_bytes(),
        STREAM_GENS_VERSION,
        Endian::Big,
        "table stream generations",
    )?;
    Ok(payload.0)
}

pub(crate) fn load_stored_stream_gens_snap(
    snap: &Snapshot,
    table_id: TableId,
) -> Result<Vec<StoredStreamGeneration>> {
    let key = keys::meta_key(table_id, STREAM_GENS_META)?;
    Ok(snap
        .get_with(&key, decode_stream_generations)?
        .unwrap_or_default())
}

/// Returns retained stream generations for `PollCdcResp`, falling back to the active schema spec
/// only if a legacy table enabled streams before generation tracking existed.
pub(crate) fn load_stream_gens_for_poll(
    snap: &Snapshot,
    schema: &TableSchema,
) -> Result<Vec<StreamGeneration>> {
    let stored = load_stored_stream_gens_snap(snap, schema.id)?;
    if !stored.is_empty() {
        return Ok(stored.into_iter().map(|e| e.generation).collect());
    }
    if let Some(spec) = schema.stream_specification.as_ref()
        && spec.enabled
        && let Some(view_type) = spec.view_type
    {
        return Ok(vec![StreamGeneration {
            label_ms: spec.label_ms,
            view_type,
            enabled: true,
            activation_seq: 1,
            closure_seq: None,
        }]);
    }
    Ok(Vec::new())
}

fn load_stored_stream_gens_tx(
    tx: &TableWriteTx,
    table_id: TableId,
) -> Result<Vec<StoredStreamGeneration>> {
    let key = keys::meta_key(table_id, STREAM_GENS_META)?;
    Ok(tx
        .with_value(&key, decode_stream_generations)?
        .unwrap_or_default())
}

pub(crate) fn save_stored_stream_gens_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    entries: &[StoredStreamGeneration],
) -> Result<()> {
    let key = keys::meta_key(table_id, STREAM_GENS_META)?;
    if entries.is_empty() {
        tx.delete(&key)?;
    } else {
        let encoded = encode_stream_generations(entries)?;
        tx.put(&key, &encoded)?;
    }
    Ok(())
}

fn close_open_generations(entries: &mut [StoredStreamGeneration], cur_seq: u64, now_ms: u64) {
    for entry in entries {
        if entry.generation.enabled {
            entry.generation.enabled = false;
            entry.generation.closure_seq = Some(cur_seq);
            entry.disabled_at_ms = Some(now_ms);
        }
    }
}

/// Atomically records stream enable/disable/re-enable generation bounds inside a schema write tx.
pub(crate) fn record_stream_transition_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    prev_spec: Option<&StreamSpecification>,
    next_spec: Option<&StreamSpecification>,
    now_ms: u64,
) -> Result<()> {
    let cur_seq = read_u64_meta_tx(tx, table_id, b"cdc_seq", INVALID_CDC_SEQ)?;
    let mut entries = load_stored_stream_gens_tx(tx, table_id)?;
    let orig = entries.clone();

    // Seed a legacy pre-existing active generation if one is being closed or superseded.
    if entries.is_empty()
        && let Some(prev) = prev_spec
        && prev.enabled
        && let Some(view_type) = prev.view_type
    {
        let same_active = next_spec.is_some_and(|n| n.enabled && n.label_ms == prev.label_ms);
        if !same_active {
            entries.push(StoredStreamGeneration {
                generation: StreamGeneration {
                    label_ms: prev.label_ms,
                    view_type,
                    enabled: false,
                    activation_seq: 1,
                    closure_seq: Some(cur_seq),
                },
                disabled_at_ms: Some(now_ms),
            });
        }
    }

    match next_spec {
        Some(next) if next.enabled => {
            let view_type = next.view_type.ok_or_else(|| {
                Error::InvalidArgument("enabled stream requires a view type".into())
            })?;
            if let Some(existing) = entries
                .iter_mut()
                .find(|e| e.generation.label_ms == next.label_ms && e.generation.enabled)
            {
                existing.generation.view_type = view_type;
            } else {
                close_open_generations(&mut entries, cur_seq, now_ms);
                let activation_seq = cur_seq.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("cdc sequence overflow on stream enable".into())
                })?;
                entries.push(StoredStreamGeneration {
                    generation: StreamGeneration {
                        label_ms: next.label_ms,
                        view_type,
                        enabled: true,
                        activation_seq,
                        closure_seq: None,
                    },
                    disabled_at_ms: None,
                });
                while entries.len() > MAX_STREAM_GENERATIONS {
                    if let Some(idx) = entries.iter().position(|e| !e.generation.enabled) {
                        entries.remove(idx);
                    } else {
                        break;
                    }
                }
            }
        }
        _ => {
            close_open_generations(&mut entries, cur_seq, now_ms);
        }
    }

    if entries != orig {
        save_stored_stream_gens_tx(tx, table_id, &entries)?;
    }
    Ok(())
}

/// Returns `true` if at least one `/cdc/<seq>` key exists in `[start_seq, end_seq]`.
fn has_cdc_in_range_snap(
    snap: &Snapshot,
    table_id: TableId,
    start_seq: u64,
    end_seq: u64,
) -> Result<bool> {
    if end_seq < start_seq {
        return Ok(false);
    }
    let start = keys::cdc_key(table_id, start_seq)?;
    let prefix = keys::cdc_prefix(table_id)?;
    let end = match end_seq.checked_add(1) {
        Some(seq) => Some(keys::cdc_key(table_id, seq)?),
        None => keys::prefix_end(&prefix),
    };
    let mut found = false;
    scan_snapshot_range(snap, &start, end.as_deref(), None, true, |_, _| {
        found = true;
        Ok(false)
    })?;
    Ok(found)
}

/// Collects closed generation `label_ms` values eligible for pruning: both past retention and with
/// zero remaining CDC records in `[activation_seq, closure_seq]`.
pub(crate) fn find_prunable_stream_gen_labels(
    snap: &Snapshot,
    table_id: TableId,
    now_ms: u64,
    retention_ms: u64,
) -> Result<Vec<u64>> {
    let entries = load_stored_stream_gens_snap(snap, table_id)?;
    let mut prunable = Vec::new();
    for entry in entries {
        if let (Some(disabled_at_ms), Some(closure_seq)) =
            (entry.disabled_at_ms, entry.generation.closure_seq)
            && !entry.generation.enabled
            && is_cdc_stream_expired(disabled_at_ms, now_ms, retention_ms)
            && !has_cdc_in_range_snap(snap, table_id, entry.generation.activation_seq, closure_seq)?
        {
            prunable.push(entry.generation.label_ms);
        }
    }
    Ok(prunable)
}

/// Removes closed stream generations whose `label_ms` is in `prunable_labels`.
pub(crate) fn prune_stream_gens_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    prunable_labels: &[u64],
) -> Result<bool> {
    if prunable_labels.is_empty() {
        return Ok(false);
    }
    let mut entries = load_stored_stream_gens_tx(tx, table_id)?;
    let before = entries.len();
    entries.retain(|e| e.generation.enabled || !prunable_labels.contains(&e.generation.label_ms));
    if entries.len() == before {
        return Ok(false);
    }
    save_stored_stream_gens_tx(tx, table_id, &entries)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn stream_generations_sealed_codec_contract() {
        let samples = vec![
            StoredStreamGeneration {
                generation: StreamGeneration {
                    label_ms: 1_700_000_000_001,
                    view_type: StreamViewType::OldImage,
                    enabled: false,
                    activation_seq: 1,
                    closure_seq: Some(5),
                },
                disabled_at_ms: Some(1_700_000_010_000),
            },
            StoredStreamGeneration {
                generation: StreamGeneration {
                    label_ms: 1_700_000_020_000,
                    view_type: StreamViewType::NewAndOldImages,
                    enabled: true,
                    activation_seq: 9,
                    closure_seq: None,
                },
                disabled_at_ms: None,
            },
        ];
        assert_sealed_codec_contract(
            &samples,
            Magic::TableStreamGenerations,
            |v| encode_stream_generations(v),
            decode_stream_generations,
        );
        assert_rejects_legacy_json(decode_stream_generations);
    }
}
