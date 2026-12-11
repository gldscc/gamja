//! Stateless L5 KVStore protocol crate: zero-copy RESP2/RESP3 streaming codec
//! and single-authority `TablePort` DDB command engine.

#![forbid(unsafe_code)]

pub mod auth;
pub mod control;
pub mod engine;
pub mod pubsub;
pub mod resp;

pub use auth::{AuthVerifier, StaticPasswordAuth};
pub use control::{
    AWS_WIRE_ENGINE, CANONICAL_ENGINE, CLUSTER_STATUS_AVAILABLE, ClusterEndpoint, ClusterPage,
    CreateClusterInput, DEFAULT_KVSTORE_PORT, KvstoreClusterRecord, KvstoreControlStore,
    MAX_CLUSTER_TAGS, ModifyClusterInput, validate_cluster_id, validate_namespace,
    validate_tag_keys, validate_tags,
};
pub use engine::{Keyspace, KvEngine, SessionState};
pub use pubsub::{
    DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES, DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS, DisconnectReason,
    MAX_SUBSCRIPTIONS_PER_CONN, PUBSUB_QUERY_LIMIT, PUBSUB_STRIPES, PUBSUB_TTL_SECS, PubSubBroker,
    PubSubConfig, PubSubCounters, PubSubScope, SubscriberHandle,
};
pub use resp::{
    RespDecodeError, RespDecoder, RespValue, RespVersion, decode_frame, encode_frame, encoded_len,
};
