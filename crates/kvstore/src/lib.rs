//! Stateless L5 KVStore protocol crate: zero-copy RESP2/RESP3 streaming codec
//! and single-authority `TablePort` DDB command engine.

#![forbid(unsafe_code)]

pub mod auth;
pub mod engine;
pub mod resp;

pub use auth::{AuthVerifier, StaticPasswordAuth};
pub use engine::{Keyspace, KvEngine, SessionState};
pub use resp::{RespDecodeError, RespDecoder, RespValue, RespVersion, decode_frame, encode_frame};
