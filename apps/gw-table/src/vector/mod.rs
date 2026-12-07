//! Vector, hybrid, and multi-vector HTTP adapters, JSON codecs, and multi-partition pushdown.

pub(crate) mod codec;
pub(crate) mod http;
pub(crate) mod hybrid;
pub(crate) mod pipeline;
pub(crate) mod pushdown;

pub use http::{VectorGatewayBackend, handle_target_compact_vectors, handle_target_query_vectors};
pub use hybrid::{handle_target_hybrid_search, handle_target_multivec_search};
