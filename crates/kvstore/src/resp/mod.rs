//! Streaming zero-copy RESP2 and RESP3 wire codec.

pub mod decoder;
pub mod encoder;
pub mod value;

pub use decoder::{
    MAX_ARRAY_LEN, MAX_BULK_BYTES, MAX_INLINE_LINE_BYTES, MAX_NESTING_DEPTH, RespDecodeError,
    decode_frame,
};
pub use encoder::{encode_frame, encode_to_bytes};
pub use value::{RespValue, RespVersion};
