//! Storage-Native Auto-RAG CLI subcommands: `gamja rag {create, list, status, delete}`.

use crate::{
    ArgCursor,
    branch_http::{BackendFlags, RagBackend, console_get, console_post, encode_query_component},
    output::OutputFormat,
    remote::ConnectionFlags,
    text,
};
use contracts::auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, AutoRagStatusReply,
    CreateAutoRagPolicyReq, DEFAULT_AUTO_RAG_CHUNK_OVERLAP, DEFAULT_AUTO_RAG_CHUNK_TOKENS,
    DEFAULT_AUTO_RAG_MAX_OBJECT_BYTES, EmbedEndpointConfig, MAX_AUTO_RAG_ID_BYTES,
};
use model::{Error, Result};
use serde::Deserialize;
use serde_json::json;
use std::{
    ffi::OsString,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use volume::{Snapshot, Store, extent::ExtentRef, tree::MAX_SCAN};

const POLICY_PREFIX: &[u8] = b"\x82rag_policy/";
const STATS_PREFIX: &[u8] = b"\x82rag_stats/";
const IDX_PREFIX: &[u8] = b"\x82rag_idx/";
const INLINE_TAG: u8 = 0;
const EXTENT_TAG: u8 = 1;
const DEFAULT_EMBED_DIMS: usize = 1536;

pub const RAG_USAGE: &str = "Usage:
  gamja rag create --id <id> --bucket <bucket> --table <table> [--prefix <pfx>] [--chunk-tokens 512] [--overlap 64] [--embed-url <url> --embed-model <model> [--embed-dims 1536] [--embed-key <key>] [--allow-local-loopback]] [--no-bm25] [--max-object-bytes <n>] [--disabled] [--json]
  gamja rag list [--bucket <bucket>] [--json]
  gamja rag status <id> [--json]
  gamja rag delete <id> [--json]

Target Flags (either Console HTTP or Local Offline Store):
  --console <http://host:8080>   Use gamja-console HTTP API (or GAMJA_CONSOLE)
  --user-space                   Use /console/api/user/autorag instead of /console/api/admin/autorag
  --username <u> --password <p>  Console session credentials (or GAMJA_CONSOLE_USER / GAMJA_CONSOLE_PASSWORD)
  --cookie <val> --csrf <tok>    Existing Console session cookie & CSRF token
  --config <storage.toml>        Operate directly on local volume::Store devices
  --image <pool.img>             Operate directly on a single local volume image";

#[derive(Debug, Deserialize)]
struct PersistedDlqRecord {
    entry: AutoRagDlqEntry,
}

pub fn run(_conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut top_json = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && (s == "--help" || s == "-h" || s == "help") {
            println!("{RAG_USAGE}");
            return Ok(());
        }
        if sub_os.is_none() && s == "--json" {
            top_json = true;
            continue;
        }
        if sub_os.is_none() && !s.starts_with('-') {
            sub_os = Some(arg);
        } else {
            rest.push(arg.clone());
        }
    }
    let Some(sub) = sub_os else {
        println!("{RAG_USAGE}");
        return Ok(());
    };
    let sub_str = text(sub)?;
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{RAG_USAGE}");
        return Ok(());
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    match sub_str {
        "create" => cmd_create(_conn, &rest, effective_fmt),
        "list" => cmd_list(_conn, &rest, effective_fmt),
        "status" => cmd_status(_conn, &rest, effective_fmt),
        "delete" => cmd_delete(_conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(RAG_USAGE)),
    }
}

fn cmd_create(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut id_raw: Option<String> = None;
    let mut bucket_raw: Option<String> = None;
    let mut table_raw: Option<String> = None;
    let mut prefix_filter = String::new();
    let mut chunk_tokens = DEFAULT_AUTO_RAG_CHUNK_TOKENS;
    let mut chunk_overlap = DEFAULT_AUTO_RAG_CHUNK_OVERLAP;
    let mut embed_url: Option<String> = None;
    let mut embed_model: Option<String> = None;
    let mut embed_dims = DEFAULT_EMBED_DIMS;
    let mut embed_key: Option<String> = None;
    let mut allow_local_loopback = false;
    let mut sparse_bm25 = true;
    let mut max_object_bytes = DEFAULT_AUTO_RAG_MAX_OBJECT_BYTES;
    let mut enabled = true;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--id" => id_raw = Some(cursor.next_string("--id requires a policy id")?),
            "--bucket" => bucket_raw = Some(cursor.next_string("--bucket requires a bucket name")?),
            "--table" => table_raw = Some(cursor.next_string("--table requires a table name")?),
            "--prefix" => {
                prefix_filter = cursor.next_string("--prefix requires an object prefix")?
            }
            "--chunk-tokens" => {
                chunk_tokens = cursor.next_num("--chunk-tokens requires a token count")?;
            }
            "--overlap" => {
                chunk_overlap = cursor.next_num("--overlap requires a token overlap count")?;
            }
            "--embed-url" => {
                embed_url = Some(cursor.next_string("--embed-url requires an endpoint URL")?);
            }
            "--embed-model" => {
                embed_model = Some(cursor.next_string("--embed-model requires a model name")?);
            }
            "--embed-dims" => {
                embed_dims = cursor.next_num("--embed-dims requires vector dimensions")?;
            }
            "--embed-key" => {
                embed_key = Some(cursor.next_string("--embed-key requires an API key")?);
            }
            "--allow-local-loopback" => allow_local_loopback = true,
            "--no-bm25" => sparse_bm25 = false,
            "--max-object-bytes" => {
                max_object_bytes = cursor.next_num("--max-object-bytes requires a byte size")?;
            }
            "--disabled" => enabled = false,
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE)),
        }
    }

    let policy_id = id_raw.ok_or(Error::InvalidArgument("rag create requires --id <id>"))?;
    let source_bucket = bucket_raw.ok_or(Error::InvalidArgument(
        "rag create requires --bucket <bucket>",
    ))?;
    let target_table = table_raw.ok_or(Error::InvalidArgument(
        "rag create requires --table <table>",
    ))?;

    let dense_embed = match (embed_url, embed_model) {
        (Some(url), Some(model)) => Some(EmbedEndpointConfig {
            endpoint_url: url,
            model,
            api_key: embed_key,
            dimensions: embed_dims,
            allow_local_loopback,
        }),
        (Some(_), None) => {
            return Err(Error::InvalidArgument(
                "rag create with --embed-url requires --embed-model <model>",
            ));
        }
        (None, Some(_)) => {
            return Err(Error::InvalidArgument(
                "rag create with --embed-model requires --embed-url <url>",
            ));
        }
        (None, None) => None,
    };

    let req = CreateAutoRagPolicyReq {
        policy_id,
        source_bucket,
        prefix_filter,
        target_table,
        vector_index_name: None,
        sparse_index_name: None,
        chunk_tokens,
        chunk_overlap,
        sparse_bm25,
        dense_embed,
        max_object_bytes,
        enabled,
    };
    req.validate()?;

    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_rag_backend()? {
        RagBackend::Local(store) => out_fmt.present(&local_upsert_policy(&store, req)?),
        RagBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let val = console_post(
                &origin,
                &format!("{prefix}/create"),
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut bucket: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--bucket" => bucket = Some(cursor.next_string("--bucket requires a bucket name")?),
            _ => return Err(Error::InvalidArgument(RAG_USAGE)),
        }
    }

    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_rag_backend()? {
        RagBackend::Local(store) => {
            let mut policies = local_list_statuses(&store)?;
            if let Some(b) = bucket.as_deref() {
                policies.retain(|p| p.policy.source_bucket == b);
            }
            out_fmt.present(&json!({ "policies": policies }))
        }
        RagBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let path = match &bucket {
                Some(b) => format!("{prefix}?bucket={}", encode_query_component(b)),
                None => prefix.to_owned(),
            };
            let val = console_get(&origin, &path, cookie.as_deref(), csrf.as_deref())?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_status(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut id_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--id" => id_raw = Some(cursor.next_string("--id requires a policy id")?),
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE)),
        }
    }

    let policy_id = id_raw.ok_or(Error::InvalidArgument("rag status requires <id>"))?;
    validate_policy_id(&policy_id)?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_rag_backend()? {
        RagBackend::Local(store) => out_fmt.present(&local_get_status(&store, &policy_id)?),
        RagBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let val = console_get(
                &origin,
                &format!("{prefix}/{}", encode_query_component(&policy_id)),
                cookie.as_deref(),
                csrf.as_deref(),
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_delete(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut id_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--id" => id_raw = Some(cursor.next_string("--id requires a policy id")?),
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE)),
        }
    }

    let policy_id = id_raw.ok_or(Error::InvalidArgument("rag delete requires <id>"))?;
    validate_policy_id(&policy_id)?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_rag_backend()? {
        RagBackend::Local(store) => {
            local_delete_policy(&store, &policy_id)?;
            out_fmt.present(&json!({
                "deleted": true,
                "policy_id": policy_id,
            }))
        }
        RagBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let val = console_post(
                &origin,
                &format!("{prefix}/{}/delete", encode_query_component(&policy_id)),
                cookie.as_deref(),
                csrf.as_deref(),
                &json!({}),
            )?;
            out_fmt.present(&val)
        }
    }
}

fn validate_policy_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > MAX_AUTO_RAG_ID_BYTES
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidArgument("invalid Auto-RAG policy_id"));
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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

fn local_upsert_policy(store: &Store, req: CreateAutoRagPolicyReq) -> Result<AutoRagStatusReply> {
    let policy = req.into_policy(now_ms())?;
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
    let stats = match snap.get(&stats_key(policy_id))? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("corrupt Auto-RAG stats JSON".into()))?,
        None => AutoRagStats {
            policy_id: policy_id.to_owned(),
            ..AutoRagStats::default()
        },
    };
    let dlq_prefix = [AUTO_RAG_DLQ_PREFIX, policy_id.as_bytes(), b"/"].concat();
    let dlq_rows = scan_prefix(&snap, &dlq_prefix)?;
    let mut dlq_entries = Vec::with_capacity(dlq_rows.len());
    for (_, raw) in dlq_rows {
        dlq_entries.push(read_tagged_dlq(&snap, &raw)?);
    }
    Ok(AutoRagStatusReply {
        policy: policy.masked(),
        stats,
        dlq_entries,
    })
}

fn local_list_statuses(store: &Store) -> Result<Vec<AutoRagStatusReply>> {
    let snap = store.snapshot()?;
    let policy_rows = scan_prefix(&snap, POLICY_PREFIX)?;
    let mut out = Vec::with_capacity(policy_rows.len());
    for (_, raw) in policy_rows {
        let policy: AutoRagPolicy = serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("corrupt Auto-RAG policy JSON".into()))?;
        let stats = match snap.get(&stats_key(&policy.policy_id))? {
            Some(s_raw) => serde_json::from_slice(&s_raw)
                .map_err(|_| Error::Corruption("corrupt Auto-RAG stats JSON".into()))?,
            None => AutoRagStats {
                policy_id: policy.policy_id.clone(),
                ..AutoRagStats::default()
            },
        };
        let dlq_prefix = [AUTO_RAG_DLQ_PREFIX, policy.policy_id.as_bytes(), b"/"].concat();
        let dlq_rows = scan_prefix(&snap, &dlq_prefix)?;
        let mut dlq_entries = Vec::with_capacity(dlq_rows.len());
        for (_, d_raw) in dlq_rows {
            dlq_entries.push(read_tagged_dlq(&snap, &d_raw)?);
        }
        out.push(AutoRagStatusReply {
            policy: policy.masked(),
            stats,
            dlq_entries,
        });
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
