//! Key lifecycle and 16-way striped `SCAN` commands.

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use contracts::table::{
    AttributeValue, BatchWriteOp, KeyScalar, MAX_QUERY_LIMIT, TableKey, TransactWriteAction,
};
use model::pattern::glob_match;

use super::schema::{
    self, ATTR_EXP_MS, ATTR_PK, ATTR_RAW_KEY, ATTR_SK, KEYSPACE_STRIPES, Keyspace, MAX_CMD_KEYS,
    META_SK,
};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

const DEFAULT_SCAN_COUNT: usize = 10;
const MAX_SCAN_PAGES_PER_CALL: usize = 16;

/// `DEL key [key ...]`
pub fn cmd_del(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() {
        return arity_err("DEL");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let mut seen = HashSet::with_capacity(args.len());
    let mut unique: Vec<(&[u8], String)> = Vec::with_capacity(args.len());
    for raw in args {
        if seen.insert(raw.as_ref()) {
            match schema::data_pk(ks, raw) {
                Ok(pk) => unique.push((raw.as_ref(), pk)),
                Err(e) => return e,
            }
        }
    }

    let meta_keys: Vec<TableKey> = unique
        .iter()
        .map(|(_, pk)| schema::table_key(pk.clone(), META_SK))
        .collect();
    let items = match engine.batch_get_chunked(&meta_keys) {
        Ok(items) => items,
        Err(e) => return e,
    };

    let now = engine.now_ms();
    let mut existing_pks = HashMap::with_capacity(items.len());
    for item in items {
        if let Some(AttributeValue::S(pk)) = item.get(ATTR_PK) {
            let live = schema::parse_meta(&item)
                .map(|m| m.is_live(now))
                .unwrap_or(false);
            existing_pks.insert(pk.clone(), live);
        }
    }

    let mut deleted: i64 = 0;
    let mut ops = Vec::with_capacity(existing_pks.len() * 2);
    for (raw_key, pk) in &unique {
        if let Some(&was_live) = existing_pks.get(pk) {
            if was_live {
                deleted += 1;
            }
            ops.push(BatchWriteOp::Delete(schema::table_key(pk.clone(), META_SK)));
            match schema::key_index_key(ks, raw_key) {
                Ok(idx_key) => ops.push(BatchWriteOp::Delete(idx_key)),
                Err(e) => return e,
            }
        }
    }

    if !ops.is_empty()
        && let Err(e) = engine.batch_write_chunked(ops)
    {
        return e;
    }
    RespValue::integer(deleted)
}

/// `EXISTS key [key ...]`
pub fn cmd_exists(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() {
        return arity_err("EXISTS");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let mut pk_by_arg = Vec::with_capacity(args.len());
    let mut seen = HashSet::with_capacity(args.len());
    let mut meta_keys = Vec::with_capacity(args.len());
    for raw in args {
        let pk = match schema::data_pk(ks, raw) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        if seen.insert(pk.clone()) {
            meta_keys.push(schema::table_key(pk.clone(), META_SK));
        }
        pk_by_arg.push(pk);
    }

    let items = match engine.batch_get_chunked(&meta_keys) {
        Ok(items) => items,
        Err(e) => return e,
    };

    let now = engine.now_ms();
    let mut live_pks = HashSet::with_capacity(items.len());
    for item in items {
        if let Some(AttributeValue::S(pk)) = item.get(ATTR_PK)
            && schema::parse_meta(&item).is_ok_and(|m| m.is_live(now))
        {
            live_pks.insert(pk.clone());
        }
    }

    let count = pk_by_arg
        .iter()
        .filter(|pk| live_pks.contains(pk.as_str()))
        .count();
    RespValue::integer(count as i64)
}

/// `EXPIRE key seconds` / `PEXPIRE key milliseconds`
pub fn cmd_expire(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], is_ms: bool) -> RespValue {
    let cmd_name = if is_ms { "PEXPIRE" } else { "EXPIRE" };
    if args.len() != 2 {
        return arity_err(cmd_name);
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let ttl_val = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(mut meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::integer(0);
    };

    if ttl_val <= 0 {
        let idx_key = match schema::key_index_key(ks, &args[0]) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let actions = vec![
            TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: schema::table_key(pk, META_SK),
                condition: None,
            },
            TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: idx_key,
                condition: None,
            },
        ];
        if let Err(e) = engine.transact_write(actions) {
            return e;
        }
        return RespValue::integer(1);
    }

    let delta_ms = if is_ms {
        ttl_val as u64
    } else {
        let Some(ms) = (ttl_val as u64).checked_mul(1_000) else {
            return RespValue::error("ERR invalid expire time");
        };
        ms
    };
    let Some(exp_ms) = engine.now_ms().checked_add(delta_ms) else {
        return RespValue::error("ERR invalid expire time");
    };

    meta.exp_ms = Some(exp_ms);
    let idx_item = match schema::key_index_item(ks, &args[0], meta.version, meta.exp_ms) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let actions = vec![
        TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::meta_item(pk, &meta),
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
    RespValue::integer(1)
}

/// `TTL key` / `PTTL key`
pub fn cmd_ttl(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], is_ms: bool) -> RespValue {
    let cmd_name = if is_ms { "PTTL" } else { "TTL" };
    if args.len() != 1 {
        return arity_err(cmd_name);
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::integer(-2);
    };
    let Some(exp_ms) = meta.exp_ms else {
        return RespValue::integer(-1);
    };
    let rem_ms = exp_ms.saturating_sub(engine.now_ms());
    if is_ms {
        RespValue::integer(rem_ms as i64)
    } else {
        RespValue::integer(rem_ms.div_ceil(1_000) as i64)
    }
}

/// `TYPE key`
pub fn cmd_type(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("TYPE");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    match engine.get_live_meta(&pk) {
        Ok(Some(meta)) => RespValue::simple_string(meta.kind.type_name()),
        Ok(None) => RespValue::simple_string("none"),
        Err(e) => e,
    }
}

/// `SCAN cursor [MATCH glob] [COUNT n]` across 16 keyspace stripes via bounded `QueryReq`.
pub fn cmd_scan(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() {
        return arity_err("SCAN");
    }
    if let Err(e) = ks.validate() {
        return e;
    }
    let (mut stripe, mut start_sk) = match parse_scan_cursor(&args[0]) {
        Ok(c) => c,
        Err(e) => return e,
    };

    let mut pattern: Option<String> = None;
    let mut count = DEFAULT_SCAN_COUNT;
    let mut idx = 1;
    while idx < args.len() {
        let Ok(opt) = std::str::from_utf8(&args[idx]) else {
            return RespValue::error("ERR syntax error");
        };
        match opt.to_ascii_uppercase().as_str() {
            "MATCH" => {
                if idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                let Ok(pat) = std::str::from_utf8(&args[idx + 1]) else {
                    return RespValue::error("ERR invalid MATCH pattern");
                };
                pattern = Some(pat.to_owned());
                idx += 2;
            }
            "COUNT" => {
                if idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                let n = match schema::parse_i64_arg(&args[idx + 1]) {
                    Ok(v) if v > 0 => (v as usize).min(MAX_QUERY_LIMIT),
                    _ => return RespValue::error("ERR syntax error"),
                };
                count = n;
                idx += 2;
            }
            _ => return RespValue::error("ERR syntax error"),
        }
    }

    let now = engine.now_ms();
    let mut results = Vec::new();
    let mut pages_queried = 0usize;
    let next_cursor: String;

    loop {
        if stripe >= KEYSPACE_STRIPES {
            next_cursor = "0".to_owned();
            break;
        }
        let pk = match schema::stripe_pk(ks, stripe) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        let exclusive_start = start_sk.take().map(|sk| schema::table_key(pk.clone(), sk));
        let remaining = count.saturating_sub(results.len()).max(1);
        let page_limit = remaining.min(MAX_QUERY_LIMIT);

        let resp = match engine.query_pk(&pk, QuerySkFilter::All, page_limit, exclusive_start) {
            Ok(r) => r,
            Err(e) => return e,
        };
        pages_queried += 1;

        for item in &resp.items {
            let exp_ms = match schema::get_u64_attr(item, ATTR_EXP_MS) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !schema::is_live(exp_ms, now) {
                continue;
            }
            let raw_key = match item.get(ATTR_RAW_KEY) {
                Some(AttributeValue::B(b)) => b.clone(),
                _ => match item.get(ATTR_SK) {
                    Some(AttributeValue::S(sk)) => match schema::decode_b64(sk) {
                        Ok(b) => b,
                        Err(e) => return e,
                    },
                    _ => continue,
                },
            };
            if let Some(pat) = &pattern {
                let candidate = String::from_utf8_lossy(&raw_key);
                if !glob_match(pat, &candidate) {
                    continue;
                }
            }
            results.push(RespValue::BulkString(Bytes::from(raw_key)));
        }

        if let Some(last_key) = resp.last_evaluated_key {
            let last_sk = match last_key.sk {
                Some(KeyScalar::String(s)) => s,
                _ => String::new(),
            };
            if results.len() >= count || pages_queried >= MAX_SCAN_PAGES_PER_CALL {
                next_cursor = format!("{stripe}:{last_sk}");
                break;
            }
            start_sk = Some(last_sk);
        } else {
            stripe += 1;
            if stripe >= KEYSPACE_STRIPES {
                next_cursor = "0".to_owned();
                break;
            }
            if results.len() >= count || pages_queried >= MAX_SCAN_PAGES_PER_CALL {
                next_cursor = format!("{stripe}:");
                break;
            }
        }
    }

    RespValue::Array(vec![
        RespValue::bulk(next_cursor),
        RespValue::Array(results),
    ])
}

fn parse_scan_cursor(raw: &[u8]) -> Result<(u8, Option<String>), RespValue> {
    let s = std::str::from_utf8(raw).map_err(|_| RespValue::error("ERR invalid cursor"))?;
    if s == "0" {
        return Ok((0, None));
    }
    let Some((stripe_str, sk_str)) = s.split_once(':') else {
        return Err(RespValue::error("ERR invalid cursor"));
    };
    let stripe = stripe_str
        .parse::<u8>()
        .map_err(|_| RespValue::error("ERR invalid cursor"))?;
    if stripe >= KEYSPACE_STRIPES {
        return Err(RespValue::error("ERR invalid cursor"));
    }
    let start_sk = if sk_str.is_empty() {
        None
    } else {
        Some(sk_str.to_owned())
    };
    Ok((stripe, start_sk))
}
