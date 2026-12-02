//! DynamoDB JSON 1.0 codecs for items, keys, attribute values, and table schemas.

pub(crate) mod ext;
pub(crate) mod json;
pub(crate) mod schema;

pub use json::{
    decode_attr_names, decode_attr_value, decode_attr_values, decode_f32_vector, decode_item,
    decode_key, decode_multi_vector, decode_return_values, decode_sparse_vector, encode_item,
    encode_key, estimate_item_bytes,
};
pub use schema::{decode_create_table, encode_table_description};
