//! Execution backends (Console HTTP and local offline `volume::Store`) for `gamja rag ...`.

use super::parse::{ParsedRagCommand, RagAction};
use crate::branch::http::{RagBackend, console_get, console_post, encode_query_component};
use contracts::auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, AutoRagStatusReply,
    CreateAutoRagPolicyReq,
};
use model::{Error, Result, time::unix_now_ms};
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;
use volume::{Snapshot, Store, extent::ExtentRef, tree::MAX_SCAN};

const POLICY_PREFIX: &[u8] = b"\x82rag_policy/";
const STATS_PREFIX: &[u8] = b"\x82rag_stats/";
const IDX_PREFIX: &[u8] = b"\x82rag_idx/";
const INLINE_TAG: u8 = 0;
const EXTENT_TAG: u8 = 1;

#[derive(Debug, Deserialize)]
struct PersistedDlqRecord {
    entry: AutoRagDlqEntry,
}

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
    [POLICY_PREFIX, policy_id.as_bytes()].concat()
}

fn stats_key(policy_id: &str) -> Vec<u8> {
    [STATS_PREFIX, policy_id.as_bytes()].concat()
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
    let rec: PersistedDlqRecord = match tag {
        INLINE_TAG => serde_json::from_slice(rest)
            .map_err(|_| Error::Corruption("corrupt Auto-RAG DLQ JSON".into()))?,
        EXTENT_TAG => {
            let ext_raw = snap.get(rest)?.ok_or(Error::NotFound)?;
            let ext = ExtentRef::decode(&ext_raw)?;
            let mut buf = vec![0u8; ext.byte_len as usize];
            snap.read_bytes(ext.address, &mut buf)?;
            serde_json::from_slice(&buf)
                .map_err(|_| Error::Corruption("corrupt Auto-RAG DLQ extent JSON".into()))?
        }
        _ => return Err(Error::Corruption("unknown Auto-RAG DLQ record tag".into())),
    };
    Ok(rec.entry)
}

fn build_status_reply(snap: &Snapshot, policy: AutoRagPolicy) -> Result<AutoRagStatusReply> {
    let stats = match snap.get(&stats_key(&policy.policy_id))? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("corrupt Auto-RAG stats JSON".into()))?,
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
    let p_bytes = serde_json::to_vec(&policy).map_err(|e| Error::Backend(Box::new(e)))?;
    let init_stats = AutoRagStats {
        policy_id: policy.policy_id.clone(),
        ..AutoRagStats::default()
    };
    let s_bytes = serde_json::to_vec(&init_stats).map_err(|e| Error::Backend(Box::new(e)))?;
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
    let policy: AutoRagPolicy = serde_json::from_slice(&raw_pol)
        .map_err(|_| Error::Corruption("corrupt Auto-RAG policy JSON".into()))?;
    build_status_reply(&snap, policy)
}

fn local_list_statuses(store: &Store) -> Result<Vec<AutoRagStatusReply>> {
    let snap = store.snapshot()?;
    let policy_rows = scan_prefix(&snap, POLICY_PREFIX)?;
    let mut out = Vec::with_capacity(policy_rows.len());
    for (_, raw) in policy_rows {
        let policy: AutoRagPolicy = serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("corrupt Auto-RAG policy JSON".into()))?;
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
        [IDX_PREFIX, policy_id.as_bytes(), b"/"].concat(),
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
