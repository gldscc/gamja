//! Durable BLAKE3-sealed (`GJRDO1`) transactional `aws_sqs` outbox persistence and delivery.
//!
//! Staged [`RdbOutboxMessage`] records are written atomically inside the same
//! `volume::Store::commit_kv_ops` WAL batch as the transaction's row mutations, and each outbox
//! key is deleted only after `SqsPort::send_message` confirms delivery.

use contracts::{
    rdb::{RdbError, RdbOutboxMessage, RdbResult},
    sqs::{SendMessageReq, SqsPort, parse_queue_arn},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use std::collections::BTreeMap;
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};

/// Reserved shard KV prefix for committed, pending-delivery RDB SQS outbox records.
pub const RDB_OUTBOX_PREFIX: &[u8] = b"\x83rdb_ob/";
const RDB_OUTBOX_MAGIC: &[u8; 6] = &Magic::RdbOutboxV1.as_6();
const RDB_OUTBOX_VERSION: u16 = 1;
const MAX_OUTBOX_BYTES: usize = 512 * 1024;

/// Encode a deterministic, commit-ordered KV key for one outbox record.
pub fn encode_outbox_key(commit_seq: u64, tx_id: u64, index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_OUTBOX_PREFIX.len() + 20);
    out.extend_from_slice(RDB_OUTBOX_PREFIX);
    out.extend_from_slice(&commit_seq.to_be_bytes());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out
}

fn write_str(w: &mut BinaryWriter, s: &str) -> Result<()> {
    w.write_bytes_u32(
        s.as_bytes(),
        MAX_OUTBOX_BYTES,
        "rdb_outbox_str",
        Endian::Big,
    )
}

fn read_str(r: &mut BinaryReader<'_>) -> Result<String> {
    let bytes = r.read_bytes_u32(MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::corruption("invalid UTF-8 in rdb outbox record"))
}

fn write_opt_str(w: &mut BinaryWriter, s: Option<&str>) -> Result<()> {
    match s {
        Some(v) => {
            w.write_u8(1);
            write_str(w, v)
        }
        None => {
            w.write_u8(0);
            Ok(())
        }
    }
}

fn read_opt_str(r: &mut BinaryReader<'_>) -> Result<Option<String>> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(read_str(r)?)),
        _ => Err(Error::corruption("invalid option tag in rdb outbox record")),
    }
}

/// Encode an [`RdbOutboxMessage`] into a BLAKE3-sealed `GJRDO1` binary frame.
pub fn encode_outbox_record(msg: &RdbOutboxMessage) -> Result<Vec<u8>> {
    seal_versioned_frame(
        RDB_OUTBOX_MAGIC,
        RDB_OUTBOX_VERSION,
        Endian::Big,
        256,
        |w| {
            write_str(w, &msg.queue_url_or_arn)?;
            write_str(w, &msg.body)?;
            write_opt_str(w, msg.message_group_id.as_deref())?;
            write_opt_str(w, msg.message_deduplication_id.as_deref())
        },
    )
}

/// Decode and BLAKE3-verify a `GJRDO1` binary frame into [`RdbOutboxMessage`].
pub fn decode_outbox_record(bytes: &[u8]) -> Result<RdbOutboxMessage> {
    if bytes.len() > MAX_OUTBOX_BYTES {
        return Err(Error::corruption("rdb outbox record exceeds bound"));
    }
    let mut r = open_sealed_frame(
        bytes,
        RDB_OUTBOX_MAGIC,
        RDB_OUTBOX_VERSION,
        Endian::Big,
        "rdb_outbox",
    )?;
    let queue_url_or_arn = read_str(&mut r)?;
    let body = read_str(&mut r)?;
    let message_group_id = read_opt_str(&mut r)?;
    let message_deduplication_id = read_opt_str(&mut r)?;
    r.finish()?;
    Ok(RdbOutboxMessage {
        queue_url_or_arn,
        body,
        message_group_id,
        message_deduplication_id,
    })
}

/// List all persisted undelivered outbox records in `store` in commit order.
pub fn list_persisted_outbox(store: &Store) -> Result<Vec<(Vec<u8>, RdbOutboxMessage)>> {
    let snap = store.snapshot()?;
    let mut out = Vec::new();
    snap.scan_prefix_iter(RDB_OUTBOX_PREFIX, volume::SCAN_PAGE)
        .visit(|key, raw| {
            let msg = decode_outbox_record(raw)?;
            out.push((key.to_vec(), msg));
            Ok(())
        })?;
    Ok(out)
}

/// Delete a confirmed-delivered outbox key from `store` via `Store::commit_kv_ops`.
pub fn delete_outbox_key(store: &Store, key: &[u8]) -> Result<()> {
    store.commit_kv_ops(&[KvOp::Delete(key)], DEFAULT_KV_COMMIT_TIMEOUT)?;
    Ok(())
}

/// Delete a confirmed-delivered outbox key through shard-scoped [`contracts::storage::KvDurabilityPort`].
pub fn delete_outbox_key_durable(
    store: &Store,
    durability: &dyn contracts::storage::KvDurabilityPort,
    key: &[u8],
) -> Result<()> {
    crate::storage::commit_rdb_kv_ops_durable(store, durability, 0, &[KvOp::Delete(key)])
}

/// Dispatch one staged [`RdbOutboxMessage`] through [`SqsPort`].
pub async fn dispatch_outbox_message(
    sqs: &dyn SqsPort,
    msg: &RdbOutboxMessage,
) -> RdbResult<String> {
    let queue_url = resolve_queue_url(sqs, &msg.queue_url_or_arn).await?;
    let resp = sqs
        .send_message(&SendMessageReq {
            queue_url,
            message_body: msg.body.clone(),
            delay_seconds: None,
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            message_deduplication_id: msg.message_deduplication_id.clone(),
            message_group_id: msg.message_group_id.clone(),
        })
        .await
        .map_err(|e| RdbError::internal(format!("aws_sqs.send_message failed: {e}")))?;
    Ok(resp.message_id)
}

/// Deliver all persisted committed outbox records in `store` via `sqs`, deleting each key only
/// upon confirmed delivery. Returns the number of records delivered and deleted.
pub async fn drain_outbox_for_store(store: &Store, sqs: &dyn SqsPort) -> RdbResult<usize> {
    drain_outbox_for_store_durable(store, &contracts::storage::NoopKvDurabilityPort, sqs).await
}

/// Deliver all persisted committed outbox records in `store` via `sqs`, deleting each confirmed
/// key through shard-scoped [`contracts::storage::KvDurabilityPort`].
///
/// Records whose destination fails canonical SQS ARN validation (SQLSTATE `22P02`, e.g. legacy
/// pre-upgrade records accepted by the previous loose parser) are permanently undeliverable and
/// are purged during recovery drain so they cannot block or remain orphaned in the outbox.
/// Transient delivery failures retain their outbox key for retry.
pub async fn drain_outbox_for_store_durable(
    store: &Store,
    durability: &dyn contracts::storage::KvDurabilityPort,
    sqs: &dyn SqsPort,
) -> RdbResult<usize> {
    let pending = list_persisted_outbox(store).map_err(RdbError::from_model_error)?;
    let mut delivered = 0usize;
    for (key, msg) in &pending {
        match dispatch_outbox_message(sqs, msg).await {
            Ok(_) => {
                delete_outbox_key_durable(store, durability, key)
                    .map_err(RdbError::from_model_error)?;
                delivered += 1;
            }
            Err(err) if err.sqlstate() == "22P02" => {
                delete_outbox_key_durable(store, durability, key)
                    .map_err(RdbError::from_model_error)?;
            }
            Err(_) => {}
        }
    }
    Ok(delivered)
}

/// Validate an SQS queue destination (`https://...` URL or canonical `arn:{aws,gamja}:sqs:...`)
/// before staging a transactional outbox message.
pub fn validate_outbox_destination(queue_url_or_arn: &str) -> RdbResult<()> {
    if queue_url_or_arn.starts_with("arn:") {
        parse_queue_arn(queue_url_or_arn)
            .map_err(|e| RdbError::invalid_text_rep(format!("invalid SQS queue ARN: {e}")))?;
    }
    Ok(())
}

async fn resolve_queue_url(sqs: &dyn SqsPort, queue_url_or_arn: &str) -> RdbResult<String> {
    if !queue_url_or_arn.starts_with("arn:") {
        return Ok(queue_url_or_arn.to_owned());
    }
    let (_region, ns, name) = parse_queue_arn(queue_url_or_arn)
        .map_err(|e| RdbError::invalid_text_rep(format!("invalid SQS queue ARN: {e}")))?;
    let resp = sqs
        .get_queue_url(&contracts::sqs::GetQueueUrlReq {
            namespace: ns,
            queue_name: name,
            queue_owner_aws_account_id: None,
        })
        .await
        .map_err(|e| RdbError::undefined_object(format!("aws_sqs queue not found: {e}")))?;
    Ok(resp.queue_url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn rdb_outbox_codec_satisfies_sealed_contract() {
        let sample = RdbOutboxMessage {
            queue_url_or_arn: "arn:aws:sqs:us-east-1:root:orders.fifo".into(),
            body: r#"{"order_id":42}"#.into(),
            message_group_id: Some("grp-1".into()),
            message_deduplication_id: Some("dedup-1".into()),
        };
        assert_sealed_codec_contract(
            &sample,
            Magic::RdbOutboxV1,
            encode_outbox_record,
            decode_outbox_record,
        );
        assert_rejects_legacy_json(decode_outbox_record);
    }
}
