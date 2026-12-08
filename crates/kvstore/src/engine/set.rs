//! Set commands: `SADD`, `SREM`, `SMEMBERS`, `SISMEMBER`, `SCARD`.

use std::collections::{BTreeMap, HashSet};

use bytes::Bytes;
use contracts::table::{AttributeValue, BatchWriteOp, Item, MAX_QUERY_LIMIT, TableKey};

use super::schema::{
    self, ATTR_MEMBER, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace,
    MAX_CMD_KEYS, META_SK,
};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

fn build_set_item(pk: &str, sk: String, member: Vec<u8>, exp_ms: Option<u64>) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(ATTR_MEMBER.to_owned(), AttributeValue::B(member));
    if let Some(exp) = exp_ms {
        item.insert(
            ATTR_TTL_SECS.to_owned(),
            AttributeValue::N(schema::ttl_secs_for(exp).to_string()),
        );
    }
    item
}

/// `SADD key member [member ...]`
pub fn cmd_sadd(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("SADD");
    }
    let members = &args[1..];
    if members.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many members (max {MAX_CMD_KEYS})"));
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
            if m.kind != KeyType::Set {
                return RespValue::error(ERR_WRONGTYPE);
            }
            (m.clone(), false)
        }
        None => (
            KeyMeta {
                kind: KeyType::Set,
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

    let mut seen = HashSet::with_capacity(members.len());
    let mut unique: Vec<(String, &[u8])> = Vec::with_capacity(members.len());
    for m in members {
        let sk = match schema::set_sk(meta.version, m) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        if seen.insert(sk.clone()) {
            unique.push((sk, m.as_ref()));
        }
    }

    let existing_sks: HashSet<String> = if is_new {
        HashSet::new()
    } else {
        let keys: Vec<TableKey> = unique
            .iter()
            .map(|(sk, _)| schema::table_key(pk.clone(), sk.clone()))
            .collect();
        match engine.batch_get_chunked(&keys) {
            Ok(items) => items
                .into_iter()
                .filter_map(|item| match item.get(ATTR_SK) {
                    Some(AttributeValue::S(sk)) => Some(sk.clone()),
                    _ => None,
                })
                .collect(),
            Err(e) => return e,
        }
    };

    let mut added = 0u64;
    let mut ops = Vec::with_capacity(unique.len() + 2);
    for (sk, raw_member) in unique {
        if !existing_sks.contains(&sk) {
            added += 1;
            ops.push(BatchWriteOp::Put(build_set_item(
                &pk,
                sk,
                raw_member.to_vec(),
                meta.exp_ms,
            )));
        }
    }
    if added == 0 && !is_new {
        return RespValue::integer(0);
    }

    meta.len = meta.len.saturating_add(added);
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

/// `SREM key member [member ...]`
pub fn cmd_srem(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("SREM");
    }
    let members = &args[1..];
    if members.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many members (max {MAX_CMD_KEYS})"));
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
    if meta.kind != KeyType::Set {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let mut seen = HashSet::with_capacity(members.len());
    let mut keys = Vec::with_capacity(members.len());
    for m in members {
        let sk = match schema::set_sk(meta.version, m) {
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

/// `SMEMBERS key`
pub fn cmd_smembers(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("SMEMBERS");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Set(Vec::new());
    };
    if meta.kind != KeyType::Set {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let prefix = schema::set_prefix(meta.version);
    let mut members = Vec::new();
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
            if let Some(AttributeValue::B(m)) = item.get(ATTR_MEMBER) {
                members.push(RespValue::BulkString(Bytes::from(m.clone())));
            } else if let Some(AttributeValue::S(sk)) = item.get(ATTR_SK)
                && let Some(b64) = sk.strip_prefix(&prefix)
            {
                match schema::decode_b64(b64) {
                    Ok(m) => members.push(RespValue::BulkString(Bytes::from(m))),
                    Err(e) => return e,
                }
            }
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    RespValue::Set(members)
}

/// `SISMEMBER key member`
pub fn cmd_sismember(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("SISMEMBER");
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
    if meta.kind != KeyType::Set {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let sk = match schema::set_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    match engine.get_item(schema::table_key(pk, sk)) {
        Ok(Some(_)) => RespValue::integer(1),
        Ok(None) => RespValue::integer(0),
        Err(e) => e,
    }
}

/// `SCARD key`
pub fn cmd_scard(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("SCARD");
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
    if meta.kind != KeyType::Set {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::integer(meta.len as i64)
}
