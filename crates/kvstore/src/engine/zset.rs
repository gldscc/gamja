//! Sorted Set (ZSet) commands: `ZADD`, `ZREM`, `ZRANGE`, `ZSCORE`, `ZCARD`.

use std::collections::{BTreeMap, HashMap, HashSet};

use bytes::Bytes;
use contracts::table::order_key::ordered_f64;
use contracts::table::{
    AttributeValue, Item, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TableKey, TransactWriteAction,
};

use super::schema::{
    self, ATTR_MEMBER, ATTR_PK, ATTR_SCORE, ATTR_SK, ATTR_TTL_SECS, ERR_WRONGTYPE, KeyMeta,
    KeyType, Keyspace, MAX_CMD_KEYS, META_SK,
};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

fn build_zm_item(pk: &str, sk: String, score: f64, exp_ms: Option<u64>) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(
        ATTR_SCORE.to_owned(),
        AttributeValue::B(score.to_be_bytes().to_vec()),
    );
    if let Some(exp) = exp_ms {
        item.insert(
            ATTR_TTL_SECS.to_owned(),
            AttributeValue::N(schema::ttl_secs_for(exp).to_string()),
        );
    }
    item
}

fn build_zs_item(pk: &str, sk: String, score: f64, member: Vec<u8>, exp_ms: Option<u64>) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(
        ATTR_SCORE.to_owned(),
        AttributeValue::B(score.to_be_bytes().to_vec()),
    );
    item.insert(ATTR_MEMBER.to_owned(), AttributeValue::B(member));
    if let Some(exp) = exp_ms {
        item.insert(
            ATTR_TTL_SECS.to_owned(),
            AttributeValue::N(schema::ttl_secs_for(exp).to_string()),
        );
    }
    item
}

fn decode_score(item: &Item) -> Option<f64> {
    let Some(AttributeValue::B(bytes)) = item.get(ATTR_SCORE) else {
        return None;
    };
    let arr: [u8; 8] = bytes.as_slice().try_into().ok()?;
    Some(f64::from_be_bytes(arr))
}

fn format_score(score: f64) -> String {
    if score == f64::INFINITY {
        "inf".to_owned()
    } else if score == f64::NEG_INFINITY {
        "-inf".to_owned()
    } else if score == 0.0 {
        "0".to_owned()
    } else {
        score.to_string()
    }
}

/// `ZADD key score member [score member ...]`
pub fn cmd_zadd(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) {
        return arity_err("ZADD");
    }
    let pair_count = (args.len() - 1) / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many members (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut order: Vec<Vec<u8>> = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<Vec<u8>, f64> = HashMap::with_capacity(pair_count);
    for pair in args[1..].as_chunks::<2>().0 {
        let score = match schema::parse_f64_arg(&pair[0]) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let member = pair[1].to_vec();
        if !dedup.contains_key(&member) {
            order.push(member.clone());
        }
        dedup.insert(member, score);
    }

    let raw_meta = match engine.get_raw_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let now = engine.now_ms();
    let (mut meta, mut is_new) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
        Some(m) => {
            if m.kind != KeyType::ZSet {
                return RespValue::error(ERR_WRONGTYPE);
            }
            (m.clone(), false)
        }
        None => (
            KeyMeta {
                kind: KeyType::ZSet,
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

    // Pre-validate all sort keys before mutating anything.
    let mut planned = Vec::with_capacity(order.len());
    for member in order {
        let Some(&score) = dedup.get(&member) else {
            continue;
        };
        let zm_sk = match schema::zset_member_sk(meta.version, &member) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        let zs_sk = match schema::zset_score_sk(meta.version, score, &member) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        planned.push((member, score, zm_sk, zs_sk));
    }

    let existing_scores: HashMap<String, f64> = if is_new {
        HashMap::new()
    } else {
        let keys: Vec<TableKey> = planned
            .iter()
            .map(|(_, _, zm_sk, _)| schema::table_key(pk.clone(), zm_sk.clone()))
            .collect();
        match engine.batch_get_chunked(&keys) {
            Ok(items) => items
                .into_iter()
                .filter_map(|item| {
                    let sk = match item.get(ATTR_SK) {
                        Some(AttributeValue::S(s)) => s.clone(),
                        _ => return None,
                    };
                    let sc = decode_score(&item)?;
                    Some((sk, sc))
                })
                .collect(),
            Err(e) => return e,
        }
    };

    // Each member takes at most 3 actions (Delete old ZS + Put ZM + Put ZS);
    // reserve 2 slots per transaction for metadata M + optional keyspace index.
    let mut total_added = 0u64;
    let mut pending: Vec<TransactWriteAction> = Vec::new();
    let max_member_actions = MAX_TRANSACT_WRITE_ITEMS - 2;

    for (member, score, zm_sk, zs_sk) in planned {
        let old_score = existing_scores.get(&zm_sk).copied();
        let needed = if old_score.is_some() { 3 } else { 2 };
        if pending.len() + needed > max_member_actions {
            if let Err(e) = flush_zset_tx(engine, ks, &args[0], &pk, &meta, is_new, &mut pending) {
                return e;
            }
            is_new = false;
        }

        if let Some(prev) = old_score {
            if ordered_f64(prev) == ordered_f64(score) {
                continue;
            }
            let old_zs_sk = match schema::zset_score_sk(meta.version, prev, &member) {
                Ok(sk) => sk,
                Err(e) => return e,
            };
            pending.push(TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: schema::table_key(pk.clone(), old_zs_sk),
                condition: None,
            });
        } else {
            total_added += 1;
            meta.len = meta.len.saturating_add(1);
        }

        pending.push(TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: build_zm_item(&pk, zm_sk, score, meta.exp_ms),
            condition: None,
        });
        pending.push(TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: build_zs_item(&pk, zs_sk, score, member, meta.exp_ms),
            condition: None,
        });
    }

    if !pending.is_empty()
        && let Err(e) = flush_zset_tx(engine, ks, &args[0], &pk, &meta, is_new, &mut pending)
    {
        return e;
    }
    RespValue::integer(total_added as i64)
}

fn flush_zset_tx(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    meta: &KeyMeta,
    is_new: bool,
    pending: &mut Vec<TransactWriteAction>,
) -> Result<(), RespValue> {
    pending.push(TransactWriteAction::Put {
        table_id: engine.table_id(),
        item: schema::meta_item(pk.to_owned(), meta),
        condition: None,
    });
    if is_new {
        let idx = schema::key_index_item(ks, raw_key, meta.version, meta.exp_ms)?;
        pending.push(TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: idx,
            condition: None,
        });
    }
    let actions = std::mem::take(pending);
    engine.transact_write(actions)
}

/// `ZREM key member [member ...]`
pub fn cmd_zrem(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("ZREM");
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
    if meta.kind != KeyType::ZSet {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let mut seen = HashSet::with_capacity(members.len());
    let mut lookup: Vec<(String, &[u8])> = Vec::with_capacity(members.len());
    for m in members {
        let zm_sk = match schema::zset_member_sk(meta.version, m) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        if seen.insert(zm_sk.clone()) {
            lookup.push((zm_sk, m.as_ref()));
        }
    }

    let keys: Vec<TableKey> = lookup
        .iter()
        .map(|(sk, _)| schema::table_key(pk.clone(), sk.clone()))
        .collect();
    let existing = match engine.batch_get_chunked(&keys) {
        Ok(items) => items,
        Err(e) => return e,
    };
    if existing.is_empty() {
        return RespValue::integer(0);
    }

    let mut scores_by_zm: HashMap<String, f64> = HashMap::with_capacity(existing.len());
    for item in existing {
        if let Some(AttributeValue::S(sk)) = item.get(ATTR_SK)
            && let Some(sc) = decode_score(&item)
        {
            scores_by_zm.insert(sk.clone(), sc);
        }
    }

    let mut removed = 0u64;
    let mut pending: Vec<TransactWriteAction> = Vec::new();
    let max_member_actions = MAX_TRANSACT_WRITE_ITEMS - 2;

    for (zm_sk, raw_member) in lookup {
        let Some(score) = scores_by_zm.get(&zm_sk).copied() else {
            continue;
        };
        if pending.len() + 2 > max_member_actions {
            pending.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.clone(), &meta),
                condition: None,
            });
            let batch = std::mem::take(&mut pending);
            if let Err(e) = engine.transact_write(batch) {
                return e;
            }
        }
        let zs_sk = match schema::zset_score_sk(meta.version, score, raw_member) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        pending.push(TransactWriteAction::Delete {
            table_id: engine.table_id(),
            key: schema::table_key(pk.clone(), zm_sk),
            condition: None,
        });
        pending.push(TransactWriteAction::Delete {
            table_id: engine.table_id(),
            key: schema::table_key(pk.clone(), zs_sk),
            condition: None,
        });
        removed += 1;
        meta.len = meta.len.saturating_sub(1);
    }

    if !pending.is_empty() {
        if meta.len == 0 {
            pending.push(TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: schema::table_key(pk, META_SK),
                condition: None,
            });
            match schema::key_index_key(ks, &args[0]) {
                Ok(idx) => pending.push(TransactWriteAction::Delete {
                    table_id: engine.table_id(),
                    key: idx,
                    condition: None,
                }),
                Err(e) => return e,
            }
        } else {
            pending.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk, &meta),
                condition: None,
            });
        }
        if let Err(e) = engine.transact_write(pending) {
            return e;
        }
    }

    RespValue::integer(removed as i64)
}

/// `ZRANGE key start stop [WITHSCORES]`
pub fn cmd_zrange(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 3 || args.len() > 4 {
        return arity_err("ZRANGE");
    }
    let start = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let stop = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let with_scores = if args.len() == 4 {
        match std::str::from_utf8(&args[3]) {
            Ok(s) if s.eq_ignore_ascii_case("WITHSCORES") => true,
            _ => return RespValue::error("ERR syntax error"),
        }
    } else {
        false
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
    if meta.kind != KeyType::ZSet {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let Some((lo, hi)) = schema::normalize_range(start, stop, meta.len) else {
        return RespValue::Array(Vec::new());
    };

    let prefix = schema::zset_score_prefix(meta.version);
    let mut entries: Vec<(u64, Vec<u8>, f64)> = Vec::new();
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
            if let (Some(AttributeValue::B(member)), Some(score)) =
                (item.get(ATTR_MEMBER), decode_score(&item))
            {
                entries.push((ordered_f64(score), member.clone(), score));
            }
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }

    // Ensure exact IEEE-754 numeric + raw-byte lexicographical tie-breaking.
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::with_capacity((hi - lo + 1) * if with_scores { 2 } else { 1 });
    for (_, member, score) in entries.into_iter().skip(lo).take(hi - lo + 1) {
        out.push(RespValue::BulkString(Bytes::from(member)));
        if with_scores {
            out.push(RespValue::bulk(format_score(score)));
        }
    }
    RespValue::Array(out)
}

/// `ZSCORE key member`
pub fn cmd_zscore(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("ZSCORE");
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
    if meta.kind != KeyType::ZSet {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let zm_sk = match schema::zset_member_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    match engine.get_item(schema::table_key(pk, zm_sk)) {
        Ok(Some(item)) => match decode_score(&item) {
            Some(sc) => RespValue::bulk(format_score(sc)),
            None => RespValue::Null,
        },
        Ok(None) => RespValue::Null,
        Err(e) => e,
    }
}

/// `ZCARD key`
pub fn cmd_zcard(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("ZCARD");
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
    if meta.kind != KeyType::ZSet {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::integer(meta.len as i64)
}
