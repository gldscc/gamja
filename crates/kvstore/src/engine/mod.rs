//! Single-authority `TablePort` DDB command engine and session state.

pub mod hash;
pub mod key_scan;
pub mod list;
pub mod schema;
pub mod set;
pub mod string;
pub mod zset;

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteTableOps, GetItemReq, Item, KeyCondition, MAX_BATCH_GET_ITEMS, MAX_BATCH_WRITE_ITEMS,
    PutItemReq, QueryReq, QueryResp, ReturnValues, TableId, TableKey, TablePort,
    TransactWriteAction, TransactWriteReq,
};
use model::time::Clock;

use crate::auth::AuthVerifier;
use crate::resp::{RespValue, RespVersion};

pub use schema::{
    ERR_NOAUTH, ERR_WRONGTYPE, KEYSPACE_STRIPES, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS,
    MAX_DB_INDEX, MAX_FIELD_BYTES, MAX_KEY_BYTES,
};

/// Per-connection mutable session state.
#[derive(Debug, Clone)]
pub struct SessionState {
    /// Monotonic connection identifier returned by `CLIENT ID` / `HELLO`.
    pub client_id: u64,
    /// Tenant namespace for key isolation.
    pub namespace: String,
    /// Cluster identifier for key isolation.
    pub cluster: String,
    /// Currently selected logical database (`0..=15`).
    pub db: u8,
    /// Negotiated wire protocol version (`Resp2` default, `Resp3` via `HELLO 3`).
    pub resp_version: RespVersion,
    /// Whether the session has passed authentication.
    pub authenticated: bool,
    /// Optional client name set via `CLIENT SETNAME` or `HELLO ... SETNAME`.
    pub client_name: Option<String>,
    /// Set to `true` after `QUIT` is processed.
    pub quit_requested: bool,
}

impl SessionState {
    /// Construct a new session state.
    ///
    /// When `auth_required` is `true`, `authenticated` starts `false` and all non-handshake
    /// commands return `-NOAUTH Authentication required.` until `AUTH` or `HELLO ... AUTH` passes.
    pub fn new(
        client_id: u64,
        namespace: impl Into<String>,
        cluster: impl Into<String>,
        auth_required: bool,
    ) -> Self {
        Self {
            client_id,
            namespace: namespace.into(),
            cluster: cluster.into(),
            db: 0,
            resp_version: RespVersion::Resp2,
            authenticated: !auth_required,
            client_name: None,
            quit_requested: false,
        }
    }

    /// Return the active `(namespace, cluster, db)` keyspace.
    pub fn keyspace(&self) -> Keyspace {
        Keyspace {
            namespace: self.namespace.clone(),
            cluster: self.cluster.clone(),
            db: self.db,
        }
    }
}

/// Single-authority `TablePort` KVStore command engine.
pub struct KvEngine {
    table_id: TableId,
    table: Arc<dyn TablePort>,
    clock: Arc<dyn Clock>,
    auth: Option<Arc<dyn AuthVerifier>>,
}

impl KvEngine {
    /// Create a new command engine parameterized by `table_id`, `TablePort`, `Clock`,
    /// and optional `AuthVerifier`.
    pub fn new(
        table_id: TableId,
        table: Arc<dyn TablePort>,
        clock: Arc<dyn Clock>,
        auth: Option<Arc<dyn AuthVerifier>>,
    ) -> Self {
        Self {
            table_id,
            table,
            clock,
            auth,
        }
    }

    /// Return the configured `TableId`.
    pub const fn table_id(&self) -> TableId {
        self.table_id
    }

    /// Current deterministic wall-clock milliseconds from the injected `Clock`.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Decode a `RespValue` command frame and execute it against `session`.
    pub fn execute_frame(&self, session: &mut SessionState, frame: &RespValue) -> RespValue {
        let Some(args) = frame.into_command_args() else {
            return RespValue::error("ERR invalid command frame");
        };
        self.execute(session, &args)
    }

    /// Execute a parsed command slice `[cmd, arg1, arg2, ...]` against `session`.
    pub fn execute(&self, session: &mut SessionState, cmd: &[Bytes]) -> RespValue {
        let Some(raw_name) = cmd.first() else {
            return RespValue::error("ERR empty command");
        };
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            return RespValue::error("ERR invalid command name");
        };
        let name = name_str.to_ascii_uppercase();
        let args = &cmd[1..];

        // Handshake & disconnect commands allowed prior to authentication.
        match name.as_str() {
            "AUTH" => return self.cmd_auth(session, args),
            "HELLO" => return self.cmd_hello(session, args),
            "QUIT" => return self.cmd_quit(session, args),
            _ => {}
        }

        if !session.authenticated {
            return RespValue::error(ERR_NOAUTH);
        }

        let ks = session.keyspace();
        match name.as_str() {
            // Connection commands
            "PING" => Self::cmd_ping(args),
            "SELECT" => Self::cmd_select(session, args),
            "CLIENT" => Self::cmd_client(session, args),
            // Key & SCAN commands
            "DEL" => key_scan::cmd_del(self, &ks, args),
            "EXISTS" => key_scan::cmd_exists(self, &ks, args),
            "EXPIRE" => key_scan::cmd_expire(self, &ks, args, false),
            "PEXPIRE" => key_scan::cmd_expire(self, &ks, args, true),
            "TTL" => key_scan::cmd_ttl(self, &ks, args, false),
            "PTTL" => key_scan::cmd_ttl(self, &ks, args, true),
            "TYPE" => key_scan::cmd_type(self, &ks, args),
            "SCAN" => key_scan::cmd_scan(self, &ks, args),
            // String commands
            "GET" => string::cmd_get(self, &ks, args),
            "SET" => string::cmd_set(self, &ks, args),
            "MGET" => string::cmd_mget(self, &ks, args),
            "MSET" => string::cmd_mset(self, &ks, args),
            "INCR" => string::cmd_incr_by(self, &ks, args, Some(1)),
            "DECR" => string::cmd_incr_by(self, &ks, args, Some(-1)),
            "INCRBY" => string::cmd_incr_by(self, &ks, args, None),
            // Hash commands
            "HGET" => hash::cmd_hget(self, &ks, args),
            "HSET" => hash::cmd_hset(self, &ks, args),
            "HMGET" => hash::cmd_hmget(self, &ks, args),
            "HGETALL" => hash::cmd_hgetall(self, &ks, args),
            "HDEL" => hash::cmd_hdel(self, &ks, args),
            "HINCRBY" => hash::cmd_hincrby(self, &ks, args),
            // List commands
            "LPUSH" => list::cmd_push(self, &ks, args, true),
            "RPUSH" => list::cmd_push(self, &ks, args, false),
            "LPOP" => list::cmd_pop(self, &ks, args, true),
            "RPOP" => list::cmd_pop(self, &ks, args, false),
            "LRANGE" => list::cmd_lrange(self, &ks, args),
            "LLEN" => list::cmd_llen(self, &ks, args),
            // Set commands
            "SADD" => set::cmd_sadd(self, &ks, args),
            "SREM" => set::cmd_srem(self, &ks, args),
            "SMEMBERS" => set::cmd_smembers(self, &ks, args),
            "SISMEMBER" => set::cmd_sismember(self, &ks, args),
            "SCARD" => set::cmd_scard(self, &ks, args),
            // ZSet commands
            "ZADD" => zset::cmd_zadd(self, &ks, args),
            "ZREM" => zset::cmd_zrem(self, &ks, args),
            "ZRANGE" => zset::cmd_zrange(self, &ks, args),
            "ZSCORE" => zset::cmd_zscore(self, &ks, args),
            "ZCARD" => zset::cmd_zcard(self, &ks, args),
            // Explicit unsupported boundary
            _ => RespValue::error(format!("ERR unsupported command '{name}'")),
        }
    }

    fn cmd_auth(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let (username, password) = match args.len() {
            1 => ("default", args[0].as_ref()),
            2 => {
                let Ok(u) = std::str::from_utf8(&args[0]) else {
                    return RespValue::error("ERR invalid username");
                };
                (u, args[1].as_ref())
            }
            _ => return arity_err("AUTH"),
        };
        let Ok(password_str) = std::str::from_utf8(password) else {
            return RespValue::error("ERR invalid password");
        };
        let Some(verifier) = &self.auth else {
            return RespValue::error("ERR Client sent AUTH, but no password is set");
        };
        match verifier.verify(username, password_str) {
            Ok(()) => {
                session.authenticated = true;
                RespValue::ok()
            }
            Err(msg) => RespValue::error(msg),
        }
    }

    fn cmd_hello(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let mut target_version = session.resp_version;
        let mut idx = 0;
        if let Some(ver_raw) = args.first() {
            let Ok(ver_str) = std::str::from_utf8(ver_raw) else {
                return RespValue::error("NOPROTO unsupported protocol version");
            };
            target_version = match ver_str {
                "2" => RespVersion::Resp2,
                "3" => RespVersion::Resp3,
                _ => return RespValue::error("NOPROTO unsupported protocol version"),
            };
            idx = 1;
        }

        let mut auth_creds: Option<(String, String)> = None;
        let mut setname: Option<String> = None;

        while idx < args.len() {
            let Ok(opt) = std::str::from_utf8(&args[idx]) else {
                return RespValue::error("ERR syntax error");
            };
            match opt.to_ascii_uppercase().as_str() {
                "AUTH" => {
                    if idx + 2 >= args.len() {
                        return RespValue::error("ERR syntax error in HELLO AUTH");
                    }
                    let (Ok(u), Ok(p)) = (
                        std::str::from_utf8(&args[idx + 1]),
                        std::str::from_utf8(&args[idx + 2]),
                    ) else {
                        return RespValue::error("ERR invalid AUTH credentials");
                    };
                    auth_creds = Some((u.to_owned(), p.to_owned()));
                    idx += 3;
                }
                "SETNAME" => {
                    if idx + 1 >= args.len() {
                        return RespValue::error("ERR syntax error in HELLO SETNAME");
                    }
                    let Ok(name) = std::str::from_utf8(&args[idx + 1]) else {
                        return RespValue::error("ERR invalid client name");
                    };
                    setname = Some(name.to_owned());
                    idx += 2;
                }
                _ => return RespValue::error("ERR syntax error"),
            }
        }

        if let Some((u, p)) = auth_creds {
            let Some(verifier) = &self.auth else {
                return RespValue::error("ERR Client sent AUTH, but no password is set");
            };
            if let Err(msg) = verifier.verify(&u, &p) {
                return RespValue::error(msg);
            }
            session.authenticated = true;
        } else if !session.authenticated {
            return RespValue::error(ERR_NOAUTH);
        }

        if let Some(name) = setname {
            if let Err(err) = validate_client_name(&name) {
                return err;
            }
            session.client_name = if name.is_empty() { None } else { Some(name) };
        }
        session.resp_version = target_version;

        let proto_num = match target_version {
            RespVersion::Resp2 => 2,
            RespVersion::Resp3 => 3,
        };
        RespValue::Map(vec![
            (RespValue::bulk("server"), RespValue::bulk("gamja-kvstore")),
            (RespValue::bulk("version"), RespValue::bulk("0.1.0")),
            (RespValue::bulk("proto"), RespValue::integer(proto_num)),
            (
                RespValue::bulk("id"),
                RespValue::integer(session.client_id as i64),
            ),
            (RespValue::bulk("mode"), RespValue::bulk("standalone")),
            (RespValue::bulk("role"), RespValue::bulk("master")),
            (RespValue::bulk("modules"), RespValue::Array(Vec::new())),
        ])
    }

    fn cmd_quit(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if !args.is_empty() {
            return arity_err("QUIT");
        }
        session.quit_requested = true;
        RespValue::ok()
    }

    fn cmd_ping(args: &[Bytes]) -> RespValue {
        match args.len() {
            0 => RespValue::pong(),
            1 => RespValue::BulkString(args[0].clone()),
            _ => arity_err("PING"),
        }
    }

    fn cmd_select(session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if args.len() != 1 {
            return arity_err("SELECT");
        }
        let Ok(idx) = schema::parse_i64_arg(&args[0]) else {
            return RespValue::error("ERR value is not an integer or out of range");
        };
        if !(0..=i64::from(MAX_DB_INDEX)).contains(&idx) {
            return RespValue::error("ERR DB index is out of range");
        }
        session.db = idx as u8;
        RespValue::ok()
    }

    fn cmd_client(session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let Some(sub_raw) = args.first() else {
            return arity_err("CLIENT");
        };
        let Ok(sub) = std::str::from_utf8(sub_raw) else {
            return RespValue::error("ERR invalid CLIENT subcommand");
        };
        let rest = &args[1..];
        match sub.to_ascii_uppercase().as_str() {
            "ID" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT ID");
                }
                RespValue::integer(session.client_id as i64)
            }
            "GETNAME" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT GETNAME");
                }
                match &session.client_name {
                    Some(name) => RespValue::bulk(name.clone()),
                    None => RespValue::Null,
                }
            }
            "SETNAME" => {
                if rest.len() != 1 {
                    return arity_err("CLIENT SETNAME");
                }
                let Ok(name) = std::str::from_utf8(&rest[0]) else {
                    return RespValue::error("ERR invalid client name");
                };
                if let Err(err) = validate_client_name(name) {
                    return err;
                }
                session.client_name = if name.is_empty() {
                    None
                } else {
                    Some(name.to_owned())
                };
                RespValue::ok()
            }
            "INFO" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT INFO");
                }
                let name = session.client_name.as_deref().unwrap_or("");
                let resp = match session.resp_version {
                    RespVersion::Resp2 => 2,
                    RespVersion::Resp3 => 3,
                };
                RespValue::bulk(format!(
                    "id={} name={} db={} resp={}\n",
                    session.client_id, name, session.db, resp
                ))
            }
            other => RespValue::error(format!("ERR unsupported command 'CLIENT {other}'")),
        }
    }

    // -------------------------------------------------------------------------
    // Shared TablePort helpers used by command submodules
    // -------------------------------------------------------------------------

    pub(crate) fn get_item(&self, key: TableKey) -> Result<Option<Item>, RespValue> {
        let req = GetItemReq {
            table_id: self.table_id,
            key,
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        };
        self.table
            .get_item(&req)
            .map(|r| r.item)
            .map_err(map_table_err)
    }

    pub(crate) fn put_item(&self, item: Item) -> Result<(), RespValue> {
        let req = PutItemReq {
            table_id: self.table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        };
        self.table.put_item(&req).map(|_| ()).map_err(map_table_err)
    }

    pub(crate) fn get_raw_meta(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        let Some(item) = self.get_item(schema::table_key(pk, schema::META_SK))? else {
            return Ok(None);
        };
        schema::parse_meta(&item).map(Some)
    }

    pub(crate) fn get_live_meta(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        let now = self.now_ms();
        Ok(self.get_raw_meta(pk)?.filter(|m| m.is_live(now)))
    }

    /// Chunked `BatchGetReq` in slices of `MAX_BATCH_GET_ITEMS` (100).
    pub(crate) fn batch_get_chunked(&self, keys: &[TableKey]) -> Result<Vec<Item>, RespValue> {
        let mut all = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(MAX_BATCH_GET_ITEMS) {
            let req = BatchGetReq {
                tables: vec![BatchGetTableKeys {
                    table_id: self.table_id,
                    keys: chunk.to_vec(),
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                }],
            };
            let resp = self.table.batch_get(&req).map_err(map_table_err)?;
            for t in resp.tables {
                all.extend(t.items);
            }
        }
        Ok(all)
    }

    /// Chunked `BatchWriteReq` in slices of `MAX_BATCH_WRITE_ITEMS` (25).
    pub(crate) fn batch_write_chunked(&self, ops: Vec<BatchWriteOp>) -> Result<(), RespValue> {
        for chunk in ops.chunks(MAX_BATCH_WRITE_ITEMS) {
            let req = BatchWriteReq {
                tables: vec![BatchWriteTableOps {
                    table_id: self.table_id,
                    ops: chunk.to_vec(),
                }],
            };
            self.table.batch_write(&req).map_err(map_table_err)?;
        }
        Ok(())
    }

    /// Execute an atomic `TransactWriteReq`.
    pub(crate) fn transact_write(
        &self,
        actions: Vec<TransactWriteAction>,
    ) -> Result<(), RespValue> {
        if actions.is_empty() {
            return Ok(());
        }
        let req = TransactWriteReq {
            client_request_token: None,
            items: actions,
        };
        self.table
            .transact_write(&req)
            .map(|_| ())
            .map_err(map_table_err)
    }

    /// Execute a bounded `QueryReq` on partition key `pk` with optional `sk` prefix or range.
    pub(crate) fn query_pk(
        &self,
        pk: &str,
        sk_filter: QuerySkFilter<'_>,
        limit: usize,
        exclusive_start_key: Option<TableKey>,
    ) -> Result<QueryResp, RespValue> {
        let mut expr_attr_values = BTreeMap::new();
        expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
        let expression = match sk_filter {
            QuerySkFilter::All => "pk = :pk".to_owned(),
            QuerySkFilter::BeginsWith(prefix) => {
                expr_attr_values.insert(":pfx".to_owned(), AttributeValue::S(prefix.to_owned()));
                "pk = :pk AND begins_with(sk, :pfx)".to_owned()
            }
            QuerySkFilter::Between(lo, hi) => {
                expr_attr_values.insert(":lo".to_owned(), AttributeValue::S(lo.to_owned()));
                expr_attr_values.insert(":hi".to_owned(), AttributeValue::S(hi.to_owned()));
                "pk = :pk AND sk BETWEEN :lo AND :hi".to_owned()
            }
        };
        let req = QueryReq {
            table_id: self.table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit,
            exclusive_start_key,
        };
        self.table.query(&req).map_err(map_table_err)
    }
}

/// Sort-key filter variants for bounded `QueryReq`.
pub(crate) enum QuerySkFilter<'a> {
    All,
    BeginsWith(&'a str),
    Between(&'a str, &'a str),
}

/// Format standard wrong-arity error.
pub(crate) fn arity_err(cmd: &str) -> RespValue {
    RespValue::error(format!("ERR wrong number of arguments for '{cmd}' command"))
}

fn validate_client_name(name: &str) -> Result<(), RespValue> {
    if name.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(RespValue::error(
            "ERR Client names cannot contain spaces, newlines or special characters.",
        ));
    }
    Ok(())
}

fn map_table_err(err: model::Error) -> RespValue {
    RespValue::error(format!("ERR backend storage error: {err}"))
}
