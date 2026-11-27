use super::{
    RouterState,
    codec::{
        BoxBody, apply_security_headers, parse_json, parse_query, run_ops, to_val,
        validate_segment_id,
    },
};
use crate::ops_proxy::HookTestRequest;
use bytes::Bytes;
use contracts::events::HookUpsertRequest;
use http::{HeaderValue, Response};
use hyper::body::Frame;
use model::{Error, Result};
use std::{convert::Infallible, sync::Arc, time::Duration};

impl RouterState {
    pub(super) async fn handle_events_and_hooks(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> Result<serde_json::Value> {
        match (is_get, is_post, path) {
            (true, false, "/console/api/events/outbox") => {
                let params = parse_query(query);
                let since_seq = params
                    .get("since_seq")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let limit = params
                    .get("limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(50);
                let list = run_ops(&self.ops, move |ops| ops.list_outbox(since_seq, limit)).await?;
                Ok(serde_json::json!({ "events": list }))
            }
            (true, false, "/console/api/hooks") => {
                let list = run_ops(&self.ops, |ops| ops.list_hooks()).await?;
                Ok(serde_json::json!({ "hooks": list }))
            }
            (false, true, "/console/api/hooks") => {
                let req: HookUpsertRequest = parse_json(body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.upsert_hook(req)).await?)
            }
            (false, true, "/console/api/hooks/test") => {
                let req: HookTestRequest = parse_json(body_bytes)?;
                self.ops.test_hook(req).await
            }
            (false, true, p) if p.starts_with("/console/api/hooks/") && p.ends_with("/delete") => {
                let id = p
                    .strip_prefix("/console/api/hooks/")
                    .and_then(|s| s.strip_suffix("/delete"))
                    .unwrap_or("");
                validate_segment_id(id)?;
                let id = id.to_owned();
                run_ops(&self.ops, move |ops| ops.delete_hook(&id)).await
            }
            (true, false, "/console/api/hooks/dlq") => {
                let list = run_ops(&self.ops, |ops| ops.list_hook_dlq()).await?;
                Ok(serde_json::json!({ "entries": list }))
            }
            (false, true, p)
                if p.starts_with("/console/api/hooks/dlq/") && p.ends_with("/replay") =>
            {
                let id = p
                    .strip_prefix("/console/api/hooks/dlq/")
                    .and_then(|s| s.strip_suffix("/replay"))
                    .unwrap_or("");
                validate_segment_id(id)?;
                to_val(self.ops.replay_hook_dlq(id).await?)
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_sse(&self, query: &str) -> Result<Response<BoxBody>> {
        let params = parse_query(query);
        let initial_seq = params
            .get("since_seq")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let once = params.get("once").is_some_and(|v| v == "1" || v == "true");
        let ops = Arc::clone(&self.ops);

        let (tx, rx) =
            tokio::sync::mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(16);
        tokio::spawn(async move {
            let mut cursor = initial_seq;
            let ticks = if once { 1 } else { 12 };
            for i in 0..ticks {
                let ops_ref = Arc::clone(&ops);
                let list = tokio::task::spawn_blocking(move || ops_ref.list_outbox(cursor, 32))
                    .await
                    .ok()
                    .and_then(std::result::Result::ok)
                    .unwrap_or_default();
                if list.is_empty() && i == 0 {
                    let ping = ": connected\n\n";
                    if tx.send(Ok(Frame::data(Bytes::from(ping)))).await.is_err() {
                        break;
                    }
                } else {
                    for rec in list {
                        cursor = cursor.max(rec.seq);
                        if let Ok(json_line) = serde_json::to_string(&rec) {
                            let frame = format!(
                                "id: {}\nevent: cloudevent\ndata: {}\n\n",
                                rec.seq, json_line
                            );
                            if tx.send(Ok(Frame::data(Bytes::from(frame)))).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                if once {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });

        let stream = ReceiverFrameStream { rx };
        let mut resp = Response::new(BoxBody::new(stream));
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        resp.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        apply_security_headers(&mut resp);
        Ok(resp)
    }
}

struct ReceiverFrameStream {
    rx: tokio::sync::mpsc::Receiver<std::result::Result<Frame<Bytes>, Infallible>>,
}

impl hyper::body::Body for ReceiverFrameStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}
