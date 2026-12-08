//! Hash commands: `HGET`, `HSET`, `HMGET`, `HGETALL`, `HDEL`, `HINCRBY`.

use std::collections::{BTreeMap, HashMap, HashSet};

use bytes::Bytes;
use contracts::table::{
    AttributeValue, BatchWriteOp, Item, MAX_QUERY_LIMIT, TableKey, TransactWriteAction,
};

use super::schema::{
    self, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, ATTR_VAL, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace,
    MAX_CMD_KEYS, META_SK,
};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

fn build_hash_item(pk: &str, sk: String, val: Vec<u8>, exp_ms: Option<u64>) -> Item {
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

/// `HGET key field`
pub fn cmd_hget(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("HGET");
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
    if meta.kind != KeyType::Hash {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let sk = match schema::hash_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    match engine.get_item(schema::table_key(pk, sk)) {
        Ok(Some(item)) => match item.get(ATTR_VAL) {
            Some(AttributeValue::B(b)) => RespValue::BulkString(Bytes::from(b.clone())),
            _ => RespValue::Null,
        },
        Ok(None) => RespValue::Null,
        Err(e) => e,
    }
}

/// `HSET key field value [field value ...]`
pub fn cmd_hset(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) {
        return arity_err("HSET");
    }
    let pair_count = (args.len() - 1) / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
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
            if m.kind != KeyType::Hash {
                return RespValue::error(ERR_WRONGTYPE);
            }
            (m.clone(), false)
        }
        None => (
            KeyMeta {
                kind: KeyType::Hash,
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

    let mut order = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<String, &[u8]> = HashMap::with_capacity(pair_count);
    for pair in args[1..].as_chunks::<2>().0 {
        let sk = match schema::hash_sk(meta.version, &pair[0]) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        if !dedup.contains_key(&sk) {
            order.push(sk.clone());
        }
        dedup.insert(sk, pair[1].as_ref());
    }

    let existing_count = if is_new {
        0usize
    } else {
        let check_keys: Vec<TableKey> = order
            .iter()
            .map(|sk| schema::table_key(pk.clone(), sk.clone()))
            .collect();
        match engine.batch_get_chunked(&check_keys) {
            Ok(items) => items.len(),
            Err(e) => return e,
        }
    };

    let added = order.len().saturating_sub(existing_count);
    meta.len = meta.len.saturating_add(added as u64);

    let mut ops = Vec::with_capacity(order.len() + 2);
    for sk in order {
        if let Some(&val) = dedup.get(&sk) {
            ops.push(BatchWriteOp::Put(build_hash_item(
                &pk,
                sk,
                val.to_vec(),
                meta.exp_ms,
            )));
        }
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
    RespValue::integer(added as i64)
}

/// `HMGET key field [field ...]`
pub fn cmd_hmget(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("HMGET");
    }
    let fields = &args[1..];
    if fields.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Array(vec![RespValue::Null; fields.len()]);
    };
    if meta.kind != KeyType::Hash {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let mut sks = Vec::with_capacity(fields.len());
    let mut seen = HashSet::with_capacity(fields.len());
    let mut keys = Vec::with_capacity(fields.len());
    for f in fields {
        let sk = match schema::hash_sk(meta.version, f) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        if seen.insert(sk.clone()) {
            keys.push(schema::table_key(pk.clone(), sk.clone()));
        }
        sks.push(sk);
    }

    let items = match engine.batch_get_chunked(&keys) {
        Ok(items) => items,
        Err(e) => return e,
    };
    let mut vals: HashMap<String, Bytes> = HashMap::with_capacity(items.len());
    for item in items {
        if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
            (item.get(ATTR_SK), item.get(ATTR_VAL))
        {
            vals.insert(sk.clone(), Bytes::from(val.clone()));
        }
    }

    let out = sks
        .into_iter()
        .map(|sk| match vals.get(&sk) {
            Some(b) => RespValue::BulkString(b.clone()),
            None => RespValue::Null,
        })
        .collect();
    RespValue::Array(out)
}

/// `HGETALL key`
pub fn cmd_hgetall(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("HGETALL");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Map(Vec::new());
    };
    if meta.kind != KeyType::Hash {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let prefix = schema::hash_prefix(meta.version);
    let mut pairs = Vec::new();
    let mut start_key = None;
    loop {
        let resp = match engine.query_pk(
            &pk,
            QuerySkFilter::BeginsWith(&prefix),
            MAX_QUERY_LIMIT,
            start_key,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        for item in resp.items {
            if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
                (item.get(ATTR_SK), item.get(ATTR_VAL))
                && let Some(field_b64) = sk.strip_prefix(&prefix)
            {
                let raw_field = match schema::decode_b64(field_b64) {
                    Ok(f) => f,
                    Err(e) => return e,
                };
                pairs.push((
                    RespValue::BulkString(Bytes::from(raw_field)),
                    RespValue::BulkString(Bytes::from(val.clone())),
                ));
            }
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    RespValue::Map(pairs)
}

/// `HDEL key field [field ...]`
pub fn cmd_hdel(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("HDEL");
    }
    let fields = &args[1..];
    if fields.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(mut meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::integer(0);
    };
    if meta.kind != KeyType::Hash {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let mut seen = HashSet::with_capacity(fields.len());
    let mut keys = Vec::with_capacity(fields.len());
    for f in fields {
        let sk = match schema::hash_sk(meta.version, f) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        if seen.insert(sk.clone()) {
            keys.push(schema::table_key(pk.clone(), sk));
        }
    }

    let existing = match engine.batch_get_chunked(&keys) {
        Ok(items) => items,
        Err(e) => return e,
    };
    if existing.is_empty() {
        return RespValue::integer(0);
    }

    let removed = existing.len();
    meta.len = meta.len.saturating_sub(removed as u64);

    let mut ops = Vec::with_capacity(removed + 2);
    for item in existing {
        if let Some(AttributeValue::S(sk)) = item.get(ATTR_SK) {
            ops.push(BatchWriteOp::Delete(schema::table_key(
                pk.clone(),
                sk.clone(),
            )));
        }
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
    RespValue::integer(removed as i64)
}

/// `HINCRBY key field increment`
pub fn cmd_hincrby(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 3 {
        return arity_err("HINCRBY");
    }
    let delta = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let raw_meta = match engine.get_raw_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let now = engine.now_ms();
    let (mut meta, is_new_key) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
        Some(m) => {
            if m.kind != KeyType::Hash {
                return RespValue::error(ERR_WRONGTYPE);
            }
            (m.clone(), false)
        }
        None => (
            KeyMeta {
                kind: KeyType::Hash,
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

    let sk = match schema::hash_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    let existing_field = if is_new_key {
        None
    } else {
        match engine.get_item(schema::table_key(pk.clone(), sk.clone())) {
            Ok(item) => item,
            Err(e) => return e,
        }
    };

    let current = match existing_field {
        Some(ref item) => match item.get(ATTR_VAL) {
            Some(AttributeValue::B(b)) => match schema::parse_i64_arg(b) {
                Ok(v) => v,
                Err(_) => return RespValue::error("ERR hash value is not an integer"),
            },
            _ => return RespValue::error("ERR hash value is not an integer"),
        },
        None => 0,
    };
    let Some(next_val) = current.checked_add(delta) else {
        return RespValue::error("ERR increment or decrement would overflow");
    };

    if existing_field.is_none() {
        meta.len = meta.len.saturating_add(1);
    }

    let mut actions = vec![
        TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: build_hash_item(&pk, sk, next_val.to_string().into_bytes(), meta.exp_ms),
            condition: None,
        },
        TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::meta_item(pk, &meta),
            condition: None,
        },
    ];
    if is_new_key {
        match schema::key_index_item(ks, &args[0], meta.version, meta.exp_ms) {
            Ok(idx) => actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: idx,
                condition: None,
            }),
            Err(e) => return e,
        }
    }
    if let Err(e) = engine.transact_write(actions) {
        return e;
    }
    RespValue::integer(next_val)
}
