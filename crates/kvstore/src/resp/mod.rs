//! Streaming zero-copy RESP2 and RESP3 wire codec.

pub mod decoder;
pub mod encoder;
mod parse;
pub mod value;

pub use decoder::{
    MAX_ARRAY_LEN, MAX_BULK_BYTES, MAX_FRAME_BYTES, MAX_FRAME_NODES, MAX_INLINE_LINE_BYTES,
    MAX_NESTING_DEPTH, RespDecodeError, RespDecoder, decode_frame,
};
pub use encoder::{encode_frame, encode_to_bytes, encoded_len};
pub use value::{RespValue, RespVersion};
