//! Async RESP session command handlers: `AUTH`, `HELLO`, `PUBLISH`, `(P)SUBSCRIBE`,
//! and `(P)UNSUBSCRIBE` with immutable tenant binding and Pub/Sub broker delegation.

use super::session::ConnState;
use bytes::Bytes;
use gateway_kit::plane::PlanePermit;
use kvstore::{PubSubScope, RespValue, RespVersion, SubscriberHandle};

pub(super) async fn handle_auth(conn: &mut ConnState, args: &[Bytes]) {
    let (username, password) = match args.len() {
        1 => ("default", args[0].as_ref()),
        2 => {
            let Ok(u) = std::str::from_utf8(&args[0]) else {
                conn.push_frame(&RespValue::error("ERR invalid username"));
                return;
            };
            (u, args[1].as_ref())
        }
        _ => {
            conn.push_frame(&RespValue::error(
                "ERR wrong number of arguments for 'AUTH' command",
            ));
            return;
        }
    };
    let Ok(password_str) = std::str::from_utf8(password) else {
        conn.push_frame(&RespValue::error("ERR invalid password"));
        return;
    };
    match verify_and_bind(conn, username, password_str).await {
        Ok(()) => conn.push_frame(&RespValue::ok()),
        Err(msg) => conn.push_frame(&RespValue::error(msg)),
    }
}

pub(super) async fn handle_hello(conn: &mut ConnState, args: &[Bytes]) {
    let mut target_version = conn.session.resp_version;
    let mut idx = 0;
    if let Some(ver_raw) = args.first() {
        let Ok(ver_str) = std::str::from_utf8(ver_raw) else {
            conn.push_frame(&RespValue::error("NOPROTO unsupported protocol version"));
            return;
        };
        target_version = match ver_str {
            "2" => RespVersion::Resp2,
            "3" => RespVersion::Resp3,
            _ => {
                conn.push_frame(&RespValue::error("NOPROTO unsupported protocol version"));
                return;
            }
        };
        idx = 1;
    }

    let mut auth_creds: Option<(String, String)> = None;
    let mut setname: Option<String> = None;
    while idx < args.len() {
        let Ok(opt) = std::str::from_utf8(&args[idx]) else {
            conn.push_frame(&RespValue::error("ERR syntax error"));
            return;
        };
        match opt.to_ascii_uppercase().as_str() {
            "AUTH" => {
                if idx + 2 >= args.len() {
                    conn.push_frame(&RespValue::error("ERR syntax error in HELLO AUTH"));
                    return;
                }
                let (Ok(u), Ok(p)) = (
                    std::str::from_utf8(&args[idx + 1]),
                    std::str::from_utf8(&args[idx + 2]),
                ) else {
                    conn.push_frame(&RespValue::error("ERR invalid AUTH credentials"));
                    return;
                };
                auth_creds = Some((u.to_owned(), p.to_owned()));
                idx += 3;
            }
            "SETNAME" => {
                if idx + 1 >= args.len() {
                    conn.push_frame(&RespValue::error("ERR syntax error in HELLO SETNAME"));
                    return;
                }
                let Ok(name) = std::str::from_utf8(&args[idx + 1]) else {
                    conn.push_frame(&RespValue::error("ERR invalid client name"));
                    return;
                };
                setname = Some(name.to_owned());
                idx += 2;
            }
            _ => {
                conn.push_frame(&RespValue::error("ERR syntax error"));
                return;
            }
        }
    }

    if let Some((u, p)) = auth_creds
        && let Err(msg) = verify_and_bind(conn, &u, &p).await
    {
        conn.push_frame(&RespValue::error(msg));
        return;
    }

    if let Some(name) = setname {
        if name.len() > 128 || name.bytes().any(|b| b.is_ascii_whitespace() || b < 0x21) {
            conn.push_frame(&RespValue::error(
                "ERR Client names cannot contain spaces, newlines or special characters.",
            ));
            return;
        }
        conn.session.client_name = if name.is_empty() { None } else { Some(name) };
    }
    conn.session.resp_version = target_version;

    let proto_num = match target_version {
        RespVersion::Resp2 => 2,
        RespVersion::Resp3 => 3,
    };
    let reply = RespValue::Map(vec![
        (RespValue::bulk("server"), RespValue::bulk("gamja-kvstore")),
        (RespValue::bulk("version"), RespValue::bulk("0.1.0")),
        (RespValue::bulk("proto"), RespValue::integer(proto_num)),
        (
            RespValue::bulk("id"),
            RespValue::integer(conn.session.client_id as i64),
        ),
        (RespValue::bulk("mode"), RespValue::bulk("standalone")),
        (RespValue::bulk("role"), RespValue::bulk("master")),
        (RespValue::bulk("modules"), RespValue::Array(Vec::new())),
    ]);
    conn.push_frame(&reply);
}

async fn verify_and_bind(
    conn: &mut ConnState,
    username: &str,
    password: &str,
) -> Result<(), String> {
    let identity = conn
        .server
        .auth
        .verify_auth(username, password, conn.peer_ip, conn.is_tls)
        .await?;
    if conn.session.authenticated && conn.session.namespace != identity.namespace {
        return Err(
            "NOPERM cannot switch authenticated tenant namespace on an existing connection"
                .to_owned(),
        );
    }
    conn.session.namespace = identity.namespace;
    conn.session.authenticated = true;
    conn.end_preauth();
    Ok(())
}

async fn ensure_subscriber(conn: &mut ConnState) -> Result<u64, RespValue> {
    if let Some(sub) = &conn.sub_handle {
        return Ok(sub.id());
    }
    let scope = PubSubScope::new(&conn.session.namespace, &conn.session.cluster);
    let handle = conn.server.pubsub.register_subscriber(scope).await?;
    let id = handle.id();
    conn.sub_handle = Some(handle);
    Ok(id)
}

pub(super) async fn handle_subscribe(conn: &mut ConnState, args: &[Bytes], is_pattern: bool) {
    let sub_id = match ensure_subscriber(conn).await {
        Ok(id) => id,
        Err(err) => {
            conn.push_frame(&err);
            return;
        }
    };
    let res = if is_pattern {
        conn.server.pubsub.psubscribe(sub_id, args).await
    } else {
        conn.server.pubsub.subscribe(sub_id, args).await
    };
    conn.sync_subscriptions(sub_id).await;
    match res {
        Ok(frames) => {
            for frame in &frames {
                conn.push_frame(frame);
            }
        }
        Err(err) => conn.push_frame(&err),
    }
    conn.release_idle_subscriber().await;
}

pub(super) async fn handle_unsubscribe(conn: &mut ConnState, args: &[Bytes], is_pattern: bool) {
    let Some(sub_id) = conn.sub_handle.as_ref().map(SubscriberHandle::id) else {
        let kind = if is_pattern {
            "punsubscribe"
        } else {
            "unsubscribe"
        };
        if args.is_empty() {
            conn.push_frame(&RespValue::Push(vec![
                RespValue::bulk(kind),
                RespValue::Null,
                RespValue::integer(0),
            ]));
        } else {
            for target in args {
                conn.push_frame(&RespValue::Push(vec![
                    RespValue::bulk(kind),
                    RespValue::BulkString(target.clone()),
                    RespValue::integer(0),
                ]));
            }
        }
        return;
    };

    let res = if is_pattern {
        conn.server.pubsub.punsubscribe(sub_id, args).await
    } else {
        conn.server.pubsub.unsubscribe(sub_id, args).await
    };
    conn.sync_subscriptions(sub_id).await;
    // Messages queued before the unsubscribe precede its acknowledgements on the wire; the
    // session drains exactly those under output backpressure, then releases an idle handle.
    conn.defer_behind_queued(res.unwrap_or_else(|err| vec![err]));
}

pub(super) async fn handle_publish(conn: &mut ConnState, args: &[Bytes], permit: PlanePermit) {
    if args.len() != 2 {
        conn.push_frame(&RespValue::error(
            "ERR wrong number of arguments for 'PUBLISH' command",
        ));
        return;
    }
    // The broker stamps the row and delivers locally during preparation.
    // Reserve worker capacity first so the write cannot queue behind engine work.
    let Some(worker) = conn.server.executors.try_reserve_data_worker() else {
        conn.push_frame(&RespValue::error("TRYAGAIN pubsub fanout workers are busy"));
        return;
    };
    let scope = PubSubScope::new(&conn.session.namespace, &conn.session.cluster);
    let persist = match conn
        .server
        .pubsub
        .prepare_publish(&scope, &args[0], &args[1])
        .await
    {
        Ok(persist) => persist,
        Err(err) => {
            drop(worker);
            conn.push_frame(&err);
            return;
        }
    };
    let reply = match worker
        .run(move || {
            let _permit = permit;
            persist()
        })
        .await
    {
        Ok(result) => result.map_or_else(|err| err, RespValue::integer),
        Err(_) => RespValue::error("ERR pubsub fanout worker failed"),
    };
    conn.push_frame(&reply);
}
