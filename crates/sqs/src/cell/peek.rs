//! Non-destructive cursor-paginated inspection and race-safe cursor deletion over durable
//! queue cells.

use std::collections::BTreeMap;

use contracts::sqs::{
    DeleteMessageByCursorReq, DeleteMessageByCursorResp, MAX_SQS_DECODED_BYTES,
    MAX_SQS_WIRE_FRAME_BYTES, PeekMessagesReq, PeekMessagesResp, PeekedSqsMessage,
    ReceiveResponseBudget, SqsError, SqsMessage, SqsResult,
};

use super::{NUM_CELLS, QueueRuntime};
use crate::catalog::QueueRecord;

const MAX_PEEK_MESSAGES: usize = 100;
const MAX_RAW_PEEK_SCAN: usize = 256;
const MAX_GUARDED_DELETE_ATTEMPTS: usize = 8;

pub(crate) fn encode_peek_cursor(cell: u16, seq: u64) -> String {
    let mut raw = [0u8; 10];
    raw[..2].copy_from_slice(&cell.to_be_bytes());
    raw[2..].copy_from_slice(&seq.to_be_bytes());
    model::hex::encode(&raw)
}

pub(crate) fn decode_peek_cursor(cursor: &str) -> SqsResult<(u16, u64)> {
    let raw = model::hex::decode_array::<10>(cursor, "Invalid peek cursor")
        .map_err(|_| SqsError::invalid_param("Invalid peek cursor"))?;
    let cell = u16::from_be_bytes([raw[0], raw[1]]);
    if usize::from(cell) >= NUM_CELLS {
        return Err(SqsError::invalid_param("Invalid peek cursor"));
    }
    let seq = u64::from_be_bytes([
        raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
    ]);
    Ok((cell, seq))
}

impl QueueRuntime {
    /// Non-destructively scan durable messages in monotonic `(cell, seq)` order without mutating
    /// visibility timeouts, receive counts, or in-memory ready/inflight state.
    pub fn peek_messages(
        &self,
        queue: &QueueRecord,
        req: &PeekMessagesReq,
    ) -> SqsResult<PeekMessagesResp> {
        let max = req
            .max_number_of_messages
            .unwrap_or(10)
            .clamp(1, MAX_PEEK_MESSAGES as u32) as usize;
        let mut cursor = req.cursor.as_deref().map(decode_peek_cursor).transpose()?;
        let now = self.clock.now_ms();
        let retention_ms = u64::from(queue.message_retention_period) * 1000;

        let mut out = Vec::with_capacity(max);
        // Reserve 4 KiB for per-entry `"cursor"` fields and `"next_cursor"` in `PeekMessagesResp`.
        let mut budget = ReceiveResponseBudget::new(
            MAX_SQS_WIRE_FRAME_BYTES.saturating_sub(4_096),
            MAX_SQS_DECODED_BYTES,
        );
        let mut scanned_raw = 0usize;

        while out.len() < max && scanned_raw < MAX_RAW_PEEK_SCAN {
            let fetch = (max - out.len()).min(MAX_RAW_PEEK_SCAN - scanned_raw);
            let (entries, has_more) =
                self.durable
                    .scan_queue_messages_page(&self.qhash, cursor, fetch)?;
            if entries.is_empty() {
                return Ok(PeekMessagesResp {
                    messages: out,
                    next_cursor: None,
                });
            }
            let batch_len = entries.len();
            for (idx, ((cell, seq), rec)) in entries.into_iter().enumerate() {
                scanned_raw += 1;
                if rec.sent_ts_ms.saturating_add(retention_ms) <= now {
                    cursor = Some((cell, seq));
                    continue;
                }
                let body = self.durable.load_payload(&rec.payload)?;
                let mut attributes = BTreeMap::new();
                attributes.insert("SentTimestamp".to_owned(), rec.sent_ts_ms.to_string());
                attributes.insert(
                    "ApproximateReceiveCount".to_owned(),
                    rec.receive_count.to_string(),
                );
                if let Some(first_ts) = rec.first_receive_ts_ms {
                    attributes.insert(
                        "ApproximateFirstReceiveTimestamp".to_owned(),
                        first_ts.to_string(),
                    );
                }
                let msg = SqsMessage {
                    message_id: rec.message_id,
                    receipt_handle: String::new(),
                    md5_of_body: rec.md5_of_body,
                    md5_of_message_attributes: rec.md5_of_attributes,
                    body,
                    attributes,
                    message_attributes: rec.message_attributes,
                };
                let fits = budget
                    .try_admit(&msg)
                    .map_err(|e| SqsError::internal(e.to_string()))?;
                if !fits && !out.is_empty() {
                    return Ok(PeekMessagesResp {
                        messages: out,
                        next_cursor: cursor.map(|(c, s)| encode_peek_cursor(c, s)),
                    });
                }
                let entry_cursor = encode_peek_cursor(cell, seq);
                cursor = Some((cell, seq));
                out.push(PeekedSqsMessage {
                    cursor: entry_cursor.clone(),
                    message: msg,
                });
                if out.len() >= max {
                    let more = idx + 1 < batch_len || has_more;
                    return Ok(PeekMessagesResp {
                        messages: out,
                        next_cursor: more.then_some(entry_cursor),
                    });
                }
            }
            if !has_more {
                return Ok(PeekMessagesResp {
                    messages: out,
                    next_cursor: None,
                });
            }
        }

        Ok(PeekMessagesResp {
            messages: out,
            next_cursor: cursor.map(|(c, s)| encode_peek_cursor(c, s)),
        })
    }

    /// Race-safely delete one durable message at `req.cursor` if its `message_id` still matches,
    /// without altering visibility of any other message in the queue.
    pub fn delete_message_by_cursor(
        &self,
        queue: &QueueRecord,
        req: &DeleteMessageByCursorReq,
    ) -> SqsResult<DeleteMessageByCursorResp> {
        let _write_guard = self.acquire_write_guard()?;
        let (cell, seq) = decode_peek_cursor(&req.cursor)?;
        let cell_idx = (cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, seq);
        for _ in 0..MAX_GUARDED_DELETE_ATTEMPTS {
            let Some((stored, raw)) = self.durable.get_message_raw(&self.qhash, cell, seq)? else {
                return Ok(DeleteMessageByCursorResp { deleted: false });
            };
            if stored.message_id != req.message_id {
                return Ok(DeleteMessageByCursorResp { deleted: false });
            }
            if self
                .durable
                .delete_message_if_eq(&self.qhash, cell, seq, &raw)?
            {
                self.forget_deleted_by_cursor(queue, cell_idx, seq, stored.visible_at_ms);
                self.durable.release_payload(&stored.payload);
                return Ok(DeleteMessageByCursorResp { deleted: true });
            }
        }
        Err(SqsError::internal(
            "DeleteMessageByCursor lost every guarded commit to concurrent record rewrites",
        ))
    }
}
