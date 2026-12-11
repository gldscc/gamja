//! Agent-local live CloudEvents ring and `:7000` extension RPC handler.

use contracts::events::{
    LiveEventRing, LiveEventsRpcReq, LiveEventsRpcResp, MAX_LIVE_EVENTS_PUBLISH_BATCH,
};
use model::{Error, Result};
use std::sync::Arc;
use transport::LiveEventsRpcHandler;

/// Owns the per-node bounded [`LiveEventRing`] (16k, drop-oldest) exposed on `/v1/events/{publish,poll}`.
pub struct AgentLiveEventsRpc {
    ring: Arc<LiveEventRing>,
}

impl AgentLiveEventsRpc {
    pub fn new() -> Self {
        Self {
            ring: Arc::new(LiveEventRing::with_default_capacity()),
        }
    }

    pub fn with_ring(ring: Arc<LiveEventRing>) -> Self {
        Self { ring }
    }

    pub fn ring(&self) -> &Arc<LiveEventRing> {
        &self.ring
    }
}

impl Default for AgentLiveEventsRpc {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveEventsRpcHandler for AgentLiveEventsRpc {
    fn handle(&self, req: LiveEventsRpcReq) -> Result<LiveEventsRpcResp> {
        match req {
            LiveEventsRpcReq::PublishBatch { events } => {
                if events.len() > MAX_LIVE_EVENTS_PUBLISH_BATCH {
                    return Err(Error::InvalidArgument(
                        format!(
                            "live events publish batch exceeds maximum ({MAX_LIVE_EVENTS_PUBLISH_BATCH})"
                        )
                        .into(),
                    ));
                }
                for event in &events {
                    event.validate()?;
                }
                let (accepted, latest_seq) = self.ring.push_batch(events);
                Ok(LiveEventsRpcResp::Published {
                    accepted,
                    latest_seq,
                    dropped_total: self.ring.dropped_total(),
                })
            }
            LiveEventsRpcReq::Poll(poll_req) => {
                if poll_req.account.is_empty() || poll_req.namespace.is_empty() {
                    return Err(Error::InvalidArgument(
                        "live events poll requires non-empty account and namespace".into(),
                    ));
                }
                Ok(LiveEventsRpcResp::Poll(self.ring.poll(&poll_req)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::events::{
        LiveEventsPollRequest, TraceCloudEvent, TraceEventData, TraceEventType,
    };

    fn make_event(id: &str, account: &str, ns: &str, fn_name: &str) -> TraceCloudEvent {
        TraceCloudEvent::new_at(
            id,
            "/gamja/function",
            TraceEventType::FunctionInvocationStarted,
            "2026-01-02T03:04:05.000Z",
            format!("{ns}/function/{fn_name}"),
            TraceEventData::for_function(account, ns, fn_name, "started"),
        )
    }

    #[test]
    fn agent_handler_enforces_validation_scope_and_drop_oldest_counter() {
        let ring = Arc::new(LiveEventRing::new(2));
        let rpc = AgentLiveEventsRpc::with_ring(Arc::clone(&ring));

        let resp = rpc
            .handle(LiveEventsRpcReq::PublishBatch {
                events: vec![
                    make_event("e1", "acct-a", "ns-a", "fn1"),
                    make_event("e2", "acct-b", "ns-b", "fn2"),
                    make_event("e3", "acct-a", "ns-a", "fn1"),
                ],
            })
            .expect("publish succeeds");
        assert_eq!(
            resp,
            LiveEventsRpcResp::Published {
                accepted: 3,
                latest_seq: 3,
                dropped_total: 1,
            }
        );

        let poll = rpc
            .handle(LiveEventsRpcReq::Poll(LiveEventsPollRequest {
                account: "acct-a".into(),
                namespace: "ns-a".into(),
                types_glob: None,
                function_name: None,
                after_seq: 0,
                last_event_id: None,
                limit: 10,
                tail_only: false,
            }))
            .expect("poll succeeds");
        match poll {
            LiveEventsRpcResp::Poll(p) => {
                assert_eq!(p.events.len(), 1);
                assert_eq!(p.events[0].event.id, "e3");
                assert_eq!(p.dropped_total, 1);
            }
            _ => panic!("expected Poll reply"),
        }

        // Empty account/namespace must fail closed.
        assert!(
            rpc.handle(LiveEventsRpcReq::Poll(LiveEventsPollRequest {
                account: String::new(),
                namespace: "ns-a".into(),
                types_glob: None,
                function_name: None,
                after_seq: 0,
                last_event_id: None,
                limit: 10,
                tail_only: false,
            }))
            .is_err()
        );
    }
}
