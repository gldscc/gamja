//! String commands: `GET`, `SET`, `MGET`, `MSET`, `INCR`, `DECR`, `INCRBY`.

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use contracts::table::{AttributeValue, BatchWriteOp, TableKey, TransactWriteAction};

use super::schema::{
    self, ATTR_PK, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS, META_SK,
};
use super::{KvEngine, arity_err};
use crate::resp::RespValue;

/// `GET key`
pub fn cmd_get(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("GET");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Null;
    };
    if meta.kind != KeyType::String {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::BulkString(Bytes::from(meta.val.unwrap_or_default()))
}

/// `SET key value [EX seconds | PX milliseconds] [NX | XX]`
pub fn cmd_set(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("SET");
    }
    let key = &args[0];
    let val = &args[1];
    let pk = match schema::data_pk(ks, key) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut ttl_ms: Option<u64> = None;
    let mut only_if_absent = false;
    let mut only_if_present = false;
    let mut idx = 2;

    while idx < args.len() {
        let Ok(opt) = std::str::from_utf8(&args[idx]) else {
            return RespValue::error("ERR syntax error");
        };
        match opt.to_ascii_uppercase().as_str() {
            "EX" => {
                if ttl_ms.is_some() || idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                let secs = match schema::parse_i64_arg(&args[idx + 1]) {
                    Ok(v) if v > 0 => v as u64,
                    _ => return RespValue::error("ERR invalid expire time in 'set' command"),
                };
                let Some(ms) = secs.checked_mul(1_000) else {
                    return RespValue::error("ERR invalid expire time in 'set' command");
                };
                ttl_ms = Some(ms);
                idx += 2;
            }
            "PX" => {
                if ttl_ms.is_some() || idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                let ms = match schema::parse_i64_arg(&args[idx + 1]) {
                    Ok(v) if v > 0 => v as u64,
                    _ => return RespValue::error("ERR invalid expire time in 'set' command"),
                };
                ttl_ms = Some(ms);
                idx += 2;
            }
            "NX" => {
                if only_if_present {
                    return RespValue::error("ERR syntax error");
                }
                only_if_absent = true;
                idx += 1;
            }
            "XX" => {
                if only_if_absent {
                    return RespValue::error("ERR syntax error");
                }
                only_if_present = true;
                idx += 1;
            }
            _ => return RespValue::error("ERR syntax error"),
        }
    }

    let raw_meta = match engine.get_raw_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let now = engine.now_ms();
    let live = raw_meta.as_ref().is_some_and(|m| m.is_live(now));
    if (only_if_absent && live) || (only_if_present && !live) {
        return RespValue::Null;
    }

    let exp_ms = match ttl_ms {
        Some(ms) => match now.checked_add(ms) {
            Some(exp) => Some(exp),
            None => return RespValue::error("ERR invalid expire time in 'set' command"),
        },
        None => None,
    };
    let version = KeyMeta::next_version(raw_meta.as_ref());
    let new_meta = KeyMeta {
        kind: KeyType::String,
        version,
        exp_ms,
        val: Some(val.to_vec()),
        head: 0,
        tail: 0,
        len: 0,
    };
    let idx_item = match schema::key_index_item(ks, key, version, exp_ms) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let actions = vec![
        TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::meta_item(pk, &new_meta),
            condition: None,
        },
        TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: idx_item,
            condition: None,
        },
    ];
    if let Err(e) = engine.transact_write(actions) {
        return e;
    }
    RespValue::ok()
}

/// `MGET key [key ...]`
pub fn cmd_mget(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() {
        return arity_err("MGET");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let mut pks = Vec::with_capacity(args.len());
    let mut seen = HashSet::with_capacity(args.len());
    let mut keys = Vec::with_capacity(args.len());
    for raw in args {
        let pk = match schema::data_pk(ks, raw) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        if seen.insert(pk.clone()) {
            keys.push(schema::table_key(pk.clone(), META_SK));
        }
        pks.push(pk);
    }

    let items = match engine.batch_get_chunked(&keys) {
        Ok(items) => items,
        Err(e) => return e,
    };

    let now = engine.now_ms();
    let mut values: HashMap<String, Bytes> = HashMap::with_capacity(items.len());
    for item in items {
        if let Some(AttributeValue::S(pk)) = item.get(ATTR_PK)
            && let Ok(meta) = schema::parse_meta(&item)
            && meta.is_live(now)
            && meta.kind == KeyType::String
        {
            values.insert(pk.clone(), Bytes::from(meta.val.unwrap_or_default()));
        }
    }

    let out = pks
        .into_iter()
        .map(|pk| match values.get(&pk) {
            Some(b) => RespValue::BulkString(b.clone()),
            None => RespValue::Null,
        })
        .collect();
    RespValue::Array(out)
}

/// `MSET key value [key value ...]`
pub fn cmd_mset(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() || !args.len().is_multiple_of(2) {
        return arity_err("MSET");
    }
    let pair_count = args.len() / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    // Deduplicate keys preserving last-writer-wins semantics for BatchWriteItem safety.
    let mut order: Vec<String> = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<String, (&[u8], &[u8])> = HashMap::with_capacity(pair_count);
    for pair in args.as_chunks::<2>().0 {
        let pk = match schema::data_pk(ks, &pair[0]) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        if !dedup.contains_key(&pk) {
            order.push(pk.clone());
        }
        dedup.insert(pk, (pair[0].as_ref(), pair[1].as_ref()));
    }

    let existing_keys: Vec<TableKey> = order
        .iter()
        .map(|pk| schema::table_key(pk.clone(), META_SK))
        .collect();
    let existing_items = match engine.batch_get_chunked(&existing_keys) {
        Ok(items) => items,
        Err(e) => return e,
    };
    let mut existing_versions: HashMap<String, u64> = HashMap::with_capacity(existing_items.len());
    for item in existing_items {
        if let Some(AttributeValue::S(pk)) = item.get(ATTR_PK)
            && let Ok(meta) = schema::parse_meta(&item)
        {
            existing_versions.insert(pk.clone(), meta.version);
        }
    }

    let mut ops = Vec::with_capacity(order.len() * 2);
    for pk in order {
        let Some(&(raw_key, raw_val)) = dedup.get(&pk) else {
            continue;
        };
        let version = existing_versions
            .get(&pk)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let meta = KeyMeta {
            kind: KeyType::String,
            version,
            exp_ms: None,
            val: Some(raw_val.to_vec()),
            head: 0,
            tail: 0,
            len: 0,
        };
        ops.push(BatchWriteOp::Put(schema::meta_item(pk, &meta)));
        match schema::key_index_item(ks, raw_key, version, None) {
            Ok(idx) => ops.push(BatchWriteOp::Put(idx)),
            Err(e) => return e,
        }
    }

    if let Err(e) = engine.batch_write_chunked(ops) {
        return e;
    }
    RespValue::ok()
}

/// `INCR key`, `DECR key`, `INCRBY key increment`
pub fn cmd_incr_by(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    fixed_delta: Option<i64>,
) -> RespValue {
    let (key, delta) = match fixed_delta {
        Some(d) => {
            if args.len() != 1 {
                return arity_err(if d == 1 { "INCR" } else { "DECR" });
            }
            (&args[0], d)
        }
        None => {
            if args.len() != 2 {
                return arity_err("INCRBY");
            }
            let d = match schema::parse_i64_arg(&args[1]) {
                Ok(v) => v,
                Err(e) => return e,
            };
            (&args[0], d)
        }
    };

    let pk = match schema::data_pk(ks, key) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let raw_meta = match engine.get_raw_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let now = engine.now_ms();
    let live_meta = raw_meta.as_ref().filter(|m| m.is_live(now));

    let (current, version, exp_ms, need_index) = match live_meta {
        Some(meta) => {
            if meta.kind != KeyType::String {
                return RespValue::error(ERR_WRONGTYPE);
            }
            let cur = match schema::parse_i64_arg(meta.val.as_deref().unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => return e,
            };
            (cur, meta.version, meta.exp_ms, false)
        }
        None => (0, KeyMeta::next_version(raw_meta.as_ref()), None, true),
    };

    let Some(next_val) = current.checked_add(delta) else {
        return RespValue::error("ERR increment or decrement would overflow");
    };
    let new_meta = KeyMeta {
        kind: KeyType::String,
        version,
        exp_ms,
        val: Some(next_val.to_string().into_bytes()),
        head: 0,
        tail: 0,
        len: 0,
    };

    if need_index {
        let idx_item = match schema::key_index_item(ks, key, version, exp_ms) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let actions = vec![
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk, &new_meta),
                condition: None,
            },
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: idx_item,
                condition: None,
            },
        ];
        if let Err(e) = engine.transact_write(actions) {
            return e;
        }
    } else if let Err(e) = engine.put_item(schema::meta_item(pk, &new_meta)) {
        return e;
    }

    RespValue::integer(next_val)
}
