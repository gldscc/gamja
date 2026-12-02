//! Execution backends (Console HTTP and local offline `volume::Store`) for `gamja rag ...`.

use super::parse::{ParsedRagCommand, RagAction};
use crate::branch::http::{RagBackend, console_get, console_post, encode_query_component};
use contracts::auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX,
    AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, AutoRagStatusReply, CreateAutoRagPolicyReq,
    codec::{decode_dlq_record, decode_policy, decode_stats, encode_policy, encode_stats},
};
use model::{Error, Result, time::unix_now_ms};
use serde_json::json;
use std::time::Duration;
use volume::{Snapshot, Store, extent::ExtentRef, tree::MAX_SCAN};

const INLINE_TAG: u8 = 0;
const EXTENT_TAG: u8 = 1;

pub(super) fn execute(cmd: ParsedRagCommand) -> Result<()> {
    let format = cmd.format;
    match (cmd.backend.open_rag_backend()?, cmd.action) {
        (RagBackend::Local(store), RagAction::Create(req)) => {
            format.present(&local_upsert_policy(&store, *req)?)
        }
        (
            RagBackend::Console {
                origin,
                prefix,
                cookie,
                csrf,
            },
            RagAction::Create(req),
        ) => {
            let val = console_post(
                &origin,
                &format!("{prefix}/create"),
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            format.present(&val)
        }
        (RagBackend::Local(store), RagAction::List { bucket }) => {
            let mut policies = local_list_statuses(&store)?;
            if let Some(b) = bucket.as_deref() {
                policies.retain(|p| p.policy.source_bucket == b);
            }
            format.present(&json!({ "policies": policies }))
        }
        (
            RagBackend::Console {
                origin,
                prefix,
                cookie,
                csrf,
            },
            RagAction::List { bucket },
        ) => {
            let path = match &bucket {
                Some(b) => format!("{prefix}?bucket={}", encode_query_component(b)),
                None => prefix.to_owned(),
            };
            let val = console_get(&origin, &path, cookie.as_deref(), csrf.as_deref())?;
            format.present(&val)
        }
        (RagBackend::Local(store), RagAction::Status { policy_id }) => {
            format.present(&local_get_status(&store, &policy_id)?)
        }
        (
            RagBackend::Console {
                origin,
                prefix,
                cookie,
                csrf,
            },
            RagAction::Status { policy_id },
        ) => {
            let val = console_get(
                &origin,
                &format!("{prefix}/{}", encode_query_component(&policy_id)),
                cookie.as_deref(),
                csrf.as_deref(),
            )?;
            format.present(&val)
        }
        (RagBackend::Local(store), RagAction::Delete { policy_id }) => {
            local_delete_policy(&store, &policy_id)?;
            format.present(&json!({
                "deleted": true,
                "policy_id": policy_id,
            }))
        }
        (
            RagBackend::Console {
                origin,
                prefix,
                cookie,
                csrf,
            },
            RagAction::Delete { policy_id },
        ) => {
            let val = console_post(
                &origin,
                &format!("{prefix}/{}/delete", encode_query_component(&policy_id)),
                cookie.as_deref(),
                csrf.as_deref(),
                &json!({}),
            )?;
            format.present(&val)
        }
    }
}

fn policy_key(policy_id: &str) -> Vec<u8> {
    [AUTO_RAG_POLICY_PREFIX, policy_id.as_bytes()].concat()
}

fn stats_key(policy_id: &str) -> Vec<u8> {
    [AUTO_RAG_STATS_PREFIX, policy_id.as_bytes()].concat()
}

fn scan_prefix(snap: &Snapshot, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut rows = Vec::new();
    let mut cursor_buf = prefix.to_vec();
    if let Some(v) = snap.get(prefix)? {
        rows.push((prefix.to_vec(), v.as_slice().to_vec()));
    }
    loop {
        let page = snap.scan(Some(cursor_buf.as_slice()), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        let mut done = false;
        for (k, v) in &page.entries {
            if !k.starts_with(prefix) {
                done = true;
                break;
            }
            cursor_buf = k.clone();
            rows.push((k.clone(), v.clone()));
        }
        if done {
            break;
        }
    }
    Ok(rows)
}

fn read_tagged_dlq(snap: &Snapshot, raw: &[u8]) -> Result<AutoRagDlqEntry> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(Error::Corruption("empty Auto-RAG DLQ record".into()));
    };
    let rec = match tag {
        INLINE_TAG => decode_dlq_record(rest)?,
        EXTENT_TAG => {
            let ext_raw = snap.get(rest)?.ok_or(Error::NotFound)?;
            let ext = ExtentRef::decode(&ext_raw)?;
            let mut buf = vec![0u8; ext.byte_len as usize];
            snap.read_bytes(ext.address, &mut buf)?;
            decode_dlq_record(&buf)?
        }
        _ => return Err(Error::Corruption("unknown Auto-RAG DLQ record tag".into())),
    };
    Ok(rec.entry)
}

fn build_status_reply(snap: &Snapshot, policy: AutoRagPolicy) -> Result<AutoRagStatusReply> {
    let stats = match snap.get(&stats_key(&policy.policy_id))? {
        Some(raw) => decode_stats(&raw)?,
        None => AutoRagStats {
            policy_id: policy.policy_id.clone(),
            ..AutoRagStats::default()
        },
    };
    let dlq_prefix = [AUTO_RAG_DLQ_PREFIX, policy.policy_id.as_bytes(), b"/"].concat();
    let dlq_rows = scan_prefix(snap, &dlq_prefix)?;
    let mut dlq_entries = Vec::with_capacity(dlq_rows.len());
    for (_, raw) in dlq_rows {
        dlq_entries.push(read_tagged_dlq(snap, &raw)?);
    }
    Ok(AutoRagStatusReply {
        policy: policy.masked(),
        stats,
        dlq_entries,
    })
}

fn local_upsert_policy(store: &Store, req: CreateAutoRagPolicyReq) -> Result<AutoRagStatusReply> {
    let policy = req.into_policy(unix_now_ms())?;
    let p_key = policy_key(&policy.policy_id);
    let s_key = stats_key(&policy.policy_id);
    let p_bytes = encode_policy(&policy)?;
    let init_stats = AutoRagStats {
        policy_id: policy.policy_id.clone(),
        ..AutoRagStats::default()
    };
    let s_bytes = encode_stats(&init_stats)?;
    store.transaction_wait(Duration::from_secs(10), |tx| {
        tx.put(&p_key, &p_bytes)?;
        if tx.get(&s_key)?.is_none() {
            tx.put(&s_key, &s_bytes)?;
        }
        Ok(())
    })?;
    local_get_status(store, &policy.policy_id)
}

fn local_get_status(store: &Store, policy_id: &str) -> Result<AutoRagStatusReply> {
    let snap = store.snapshot()?;
    let raw_pol = snap.get(&policy_key(policy_id))?.ok_or(Error::NotFound)?;
    let policy = decode_policy(&raw_pol)?;
    build_status_reply(&snap, policy)
}

fn local_list_statuses(store: &Store) -> Result<Vec<AutoRagStatusReply>> {
    let snap = store.snapshot()?;
    let policy_rows = scan_prefix(&snap, AUTO_RAG_POLICY_PREFIX)?;
    let mut out = Vec::with_capacity(policy_rows.len());
    for (_, raw) in policy_rows {
        let policy = decode_policy(&raw)?;
        out.push(build_status_reply(&snap, policy)?);
    }
    Ok(out)
}

fn local_delete_policy(store: &Store, policy_id: &str) -> Result<()> {
    let snap = store.snapshot()?;
    let p_key = policy_key(policy_id);
    if snap.get(&p_key)?.is_none() {
        return Err(Error::NotFound);
    }
    let mut keys_to_del = vec![p_key, stats_key(policy_id)];
    for prefix in [
        [AUTO_RAG_IDX_PREFIX, policy_id.as_bytes(), b"/"].concat(),
        [AUTO_RAG_DLQ_PREFIX, policy_id.as_bytes(), b"/"].concat(),
    ] {
        for (k, _) in scan_prefix(&snap, &prefix)? {
            keys_to_del.push(k);
        }
    }
    drop(snap);
    store.transaction_wait(Duration::from_secs(10), |tx| {
        for k in &keys_to_del {
            tx.delete(k)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::auto_rag::{
        AutoRagEventKind, AutoRagObjectEvent,
        codec::{AutoRagDlqRecord, encode_dlq_record},
    };
    use volume::{Limits, device::Group};

    #[test]
    fn local_rag_store_roundtrips_binary_records_and_rejects_legacy_json() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("rag-cli.img"), 64 << 20)?,
            Limits::default(),
        )?;
        let req = CreateAutoRagPolicyReq {
            policy_id: "cli-pol".into(),
            source_bucket: "docs".into(),
            prefix_filter: "kb/".into(),
            target_table: "rag_chunks".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 256,
            chunk_overlap: 32,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 1024 * 1024,
            enabled: true,
        };
        let status = local_upsert_policy(&store, req)?;
        assert_eq!(status.policy.policy_id, "cli-pol");
        assert!(status.dlq_entries.is_empty());

        let dlq_rec = AutoRagDlqRecord {
            entry: AutoRagDlqEntry {
                entry_id: "dlq-1".into(),
                policy_id: "cli-pol".into(),
                event_type: "object.put".into(),
                bucket: "docs".into(),
                object_key: "kb/a.md".into(),
                error: "upstream 503".into(),
                retry_count: 1,
                failed_at_ms: 1_700_000_000_000,
            },
            event: AutoRagObjectEvent {
                event_id: "evt-1".into(),
                kind: AutoRagEventKind::Put,
                bucket: "docs".into(),
                object_key: "kb/a.md".into(),
                etag: Some("etag-1".into()),
                content_type: Some("text/markdown".into()),
                timestamp_ms: 1_700_000_000_000,
                payload: Some(b"hello".to_vec()),
                source_chunks: None,
            },
        };
        let mut tagged = vec![INLINE_TAG];
        tagged.extend_from_slice(&encode_dlq_record(&dlq_rec)?);
        let d_key = [AUTO_RAG_DLQ_PREFIX, b"cli-pol/dlq-1"].concat();
        store.transaction(|tx| tx.put(&d_key, &tagged))?;

        let fetched = local_get_status(&store, "cli-pol")?;
        assert_eq!(fetched.dlq_entries, vec![dlq_rec.entry]);
        assert_eq!(local_list_statuses(&store)?.len(), 1);

        // Overwrite policy with legacy JSON and confirm fail-closed rejection.
        let legacy_json = serde_json::to_vec(&fetched.policy).unwrap();
        store.transaction(|tx| tx.put(&policy_key("cli-pol"), &legacy_json))?;
        assert!(matches!(
            local_get_status(&store, "cli-pol"),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
