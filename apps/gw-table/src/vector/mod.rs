//! Vector, hybrid, and multi-vector HTTP adapters, JSON codecs, and multi-partition pushdown.

pub(crate) mod codec;
pub(crate) mod http;
pub(crate) mod hybrid;
pub(crate) mod pushdown;

pub(crate) use http::extract_table_name_field;
pub use http::{
    VectorGatewayBackend, handle_rest_vector_query, handle_target_compact_vectors,
    handle_target_query_vectors,
};
pub use hybrid::{
    handle_rest_hybrid_search, handle_rest_multivec_search, handle_target_hybrid_search,
    handle_target_multivec_search,
};
