//! List commands: `LPUSH`, `RPUSH`, `LPOP`, `RPOP`, `LRANGE`, `LLEN`.

use std::collections::BTreeMap;

use bytes::Bytes;
use contracts::table::{AttributeValue, BatchWriteOp, Item, MAX_QUERY_LIMIT};

use super::schema::{
    self, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, ATTR_VAL, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace,
    MAX_CMD_KEYS, META_SK,
};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

fn build_list_item(pk: &str, sk: String, val: Vec<u8>, exp_ms: Option<u64>) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(ATTR_VAL.to_owned(), AttributeValue::B(val));
    if let Some(exp) = exp_ms {
        item.insert(
            ATTR_TTL_SECS.to_owned(),
            AttributeValue::N(schema::ttl_secs_for(exp).to_string()),
        );
    }
    item
}

/// `LPUSH key element [element ...]` / `RPUSH key element [element ...]`
pub fn cmd_push(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], left: bool) -> RespValue {
    let cmd_name = if left { "LPUSH" } else { "RPUSH" };
    if args.len() < 2 {
        return arity_err(cmd_name);
    }
    let elements = &args[1..];
    if elements.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many elements (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let raw_meta = match engine.get_raw_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let now = engine.now_ms();
    let (mut meta, is_new) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
        Some(m) => {
            if m.kind != KeyType::List {
                return RespValue::error(ERR_WRONGTYPE);
            }
            (m.clone(), false)
        }
        None => (
            KeyMeta {
                kind: KeyType::List,
                version: KeyMeta::next_version(raw_meta.as_ref()),
                exp_ms: None,
                val: None,
                head: 0,
                tail: 0,
                len: 0,
            },
            true,
        ),
    };

    let mut ops = Vec::with_capacity(elements.len() + 2);
    for elem in elements {
        let seq = if left {
            let Some(next_head) = meta.head.checked_sub(1) else {
                return RespValue::error("ERR list sequence underflow");
            };
            meta.head = next_head;
            next_head
        } else {
            let cur_tail = meta.tail;
            let Some(next_tail) = cur_tail.checked_add(1) else {
                return RespValue::error("ERR list sequence overflow");
            };
            meta.tail = next_tail;
            cur_tail
        };
        meta.len = meta.len.saturating_add(1);
        let sk = schema::list_sk(meta.version, seq);
        ops.push(BatchWriteOp::Put(build_list_item(
            &pk,
            sk,
            elem.to_vec(),
            meta.exp_ms,
        )));
    }
    ops.push(BatchWriteOp::Put(schema::meta_item(pk, &meta)));
    if is_new {
        match schema::key_index_item(ks, &args[0], meta.version, meta.exp_ms) {
            Ok(idx) => ops.push(BatchWriteOp::Put(idx)),
            Err(e) => return e,
        }
    }
    if let Err(e) = engine.batch_write_chunked(ops) {
        return e;
    }
    RespValue::integer(meta.len as i64)
}

/// `LPOP key [count]` / `RPOP key [count]`
pub fn cmd_pop(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], left: bool) -> RespValue {
    let cmd_name = if left { "LPOP" } else { "RPOP" };
    if args.is_empty() || args.len() > 2 {
        return arity_err(cmd_name);
    }
    let multi_count: Option<usize> = if args.len() == 2 {
        match schema::parse_i64_arg(&args[1]) {
            Ok(n) if n >= 0 => Some((n as usize).min(MAX_CMD_KEYS)),
            _ => return RespValue::error("ERR value is out of range, must be positive"),
        }
    } else {
        None
    };

    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(mut meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Null;
    };
    if meta.kind != KeyType::List {
        return RespValue::error(ERR_WRONGTYPE);
    }
    if meta.len == 0 {
        return RespValue::Null;
    }

    let pop_n = match multi_count {
        Some(0) => return RespValue::Array(Vec::new()),
        Some(n) => (n as u64).min(meta.len) as usize,
        None => 1,
    };

    let mut seqs = Vec::with_capacity(pop_n);
    for _ in 0..pop_n {
        if left {
            seqs.push(meta.head);
            meta.head = meta.head.saturating_add(1);
        } else {
            meta.tail = meta.tail.saturating_sub(1);
            seqs.push(meta.tail);
        }
        meta.len = meta.len.saturating_sub(1);
    }

    let keys: Vec<_> = seqs
        .iter()
        .map(|&seq| schema::table_key(pk.clone(), schema::list_sk(meta.version, seq)))
        .collect();
    let items = match engine.batch_get_chunked(&keys) {
        Ok(items) => items,
        Err(e) => return e,
    };
    let mut by_sk: BTreeMap<String, Bytes> = BTreeMap::new();
    for item in items {
        if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
            (item.get(ATTR_SK), item.get(ATTR_VAL))
        {
            by_sk.insert(sk.clone(), Bytes::from(val.clone()));
        }
    }

    let mut popped = Vec::with_capacity(seqs.len());
    let mut ops = Vec::with_capacity(seqs.len() + 2);
    for seq in seqs {
        let sk = schema::list_sk(meta.version, seq);
        if let Some(val) = by_sk.remove(&sk) {
            popped.push(RespValue::BulkString(val));
        }
        ops.push(BatchWriteOp::Delete(schema::table_key(pk.clone(), sk)));
    }

    if meta.len == 0 {
        ops.push(BatchWriteOp::Delete(schema::table_key(pk, META_SK)));
        match schema::key_index_key(ks, &args[0]) {
            Ok(idx) => ops.push(BatchWriteOp::Delete(idx)),
            Err(e) => return e,
        }
    } else {
        ops.push(BatchWriteOp::Put(schema::meta_item(pk, &meta)));
    }
    if let Err(e) = engine.batch_write_chunked(ops) {
        return e;
    }

    if multi_count.is_some() {
        RespValue::Array(popped)
    } else {
        popped.into_iter().next().unwrap_or(RespValue::Null)
    }
}

/// `LRANGE key start stop`
pub fn cmd_lrange(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 3 {
        return arity_err("LRANGE");
    }
    let start = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let stop = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Array(Vec::new());
    };
    if meta.kind != KeyType::List {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let Some((lo_idx, hi_idx)) = schema::normalize_range(start, stop, meta.len) else {
        return RespValue::Array(Vec::new());
    };
    let Some(lo_seq) = meta.head.checked_add(lo_idx as i64) else {
        return RespValue::error("ERR list sequence overflow");
    };
    let Some(hi_seq) = meta.head.checked_add(hi_idx as i64) else {
        return RespValue::error("ERR list sequence overflow");
    };
    let lo_sk = schema::list_sk(meta.version, lo_seq);
    let hi_sk = schema::list_sk(meta.version, hi_seq);

    let mut out = Vec::with_capacity(hi_idx - lo_idx + 1);
    let mut start_key = None;
    loop {
        let resp = match engine.query_pk(
            &pk,
            QuerySkFilter::Between(&lo_sk, &hi_sk),
            MAX_QUERY_LIMIT,
            start_key,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        for item in resp.items {
            if let Some(AttributeValue::B(val)) = item.get(ATTR_VAL) {
                out.push(RespValue::BulkString(Bytes::from(val.clone())));
            }
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    RespValue::Array(out)
}

/// `LLEN key`
pub fn cmd_llen(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("LLEN");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::integer(0);
    };
    if meta.kind != KeyType::List {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::integer(meta.len as i64)
}
