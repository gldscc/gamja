//! Hybrid bounded Pub/Sub broker: microsecond in-pod delivery paired with
//! short-TTL `_gamja.kvstore.pubsub` cross-pod fan-out and OOM-proof per-subscriber queues.

pub mod broker;
pub mod config;
pub mod cursor;
pub mod ddb_fanout;
mod poller;
mod state;

pub use broker::PubSubBroker;
pub use config::{
    DEFAULT_ACTIVATION_TIMEOUT, DEFAULT_MAX_INFLIGHT_POLLS, DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES,
    DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS, MAX_CHANNEL_BYTES, MAX_POLL_INTERVAL,
    MAX_SUBSCRIPTIONS_PER_CONN, MIN_POLL_INTERVAL, PubSubConfig, PubSubCounters,
};
pub use cursor::{
    Admission, LookbackCursor, PUBSUB_MAX_CLOCK_SKEW_MS, PUBSUB_MAX_WINDOW_ROWS, WindowFault,
};
pub use ddb_fanout::{
    ATTR_CH, ATTR_PAYLOAD, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, DEFAULT_POLL_INTERVAL, DdbPubSubEvent,
    PUBSUB_QUERY_LIMIT, PUBSUB_STRIPES, PUBSUB_TTL_SECS, PubSubRow, PubSubSortKey, channel_stripe,
    parse_origin_pod, parse_pubsub_sk, poll_pubsub_stripe, pubsub_pk, pubsub_sk, window_floor_sk,
};
pub use state::{DisconnectReason, PubSubScope, SubscriberHandle, queued_frame_charge};
