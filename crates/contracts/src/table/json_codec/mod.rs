//! Canonical JSON codecs for `AttributeValue`, `TableKey`, `Item`, and `TableSchema`.
//!
//! Single Source of Truth shared across `gamja-gw-table` (DynamoDB JSON 1.0 wire format)
//! and `gamja-console` (User Table document JSON + schema creation DTOs).

mod document;
mod dynamo;
mod schema;
mod schema_ext;
mod schema_user;

pub use document::{
    attr_to_document_json, document_json_to_item, document_json_to_table_key,
    item_to_document_json, parse_key_scalar_str,
};
pub use dynamo::{
    decode_attr_names, decode_attr_value, decode_attr_values, decode_f32_vector, decode_item,
    decode_key, decode_multi_vector, decode_return_values, decode_sparse_vector, encode_attr_value,
    encode_item, encode_key, estimate_item_bytes,
};
pub use schema::{
    decode_create_table, decode_stream_specification, parse_attr_type, parse_multi_vector_metric,
    parse_payload_field_type, parse_sparse_metric_tag, parse_sparse_tokenizer,
};
pub use schema_ext::encode_table_description;
pub use schema_user::{
    CreateUserTableRequest, UserTableKeySpec, UserTableMultiVecSpec, UserTablePayloadSpec,
    UserTableSparseSpec, UserTableVectorSpec, build_user_table_spec,
};
