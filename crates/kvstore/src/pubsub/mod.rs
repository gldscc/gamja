//! Hybrid bounded Pub/Sub broker: microsecond in-pod delivery paired with
//! short-TTL `_gamja.kvstore.pubsub` cross-pod fan-out and OOM-proof per-subscriber queues.

pub mod broker;
pub mod ddb_fanout;
mod state;

pub use broker::{
    DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES, DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS, MAX_CHANNEL_BYTES,
    MAX_SUBSCRIPTIONS_PER_CONN, PubSubBroker, PubSubConfig,
};
pub use ddb_fanout::{
    ATTR_CH, ATTR_PAYLOAD, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, DEFAULT_POLL_INTERVAL, DdbPubSubEvent,
    PUBSUB_QUERY_LIMIT, PUBSUB_STRIPES, PUBSUB_TTL_SECS, channel_stripe, initial_cursor_sk,
    parse_origin_pod, poll_pubsub_stripe, pubsub_pk, pubsub_sk, write_pubsub_event,
};
pub use state::{PubSubScope, SubscriberHandle};
