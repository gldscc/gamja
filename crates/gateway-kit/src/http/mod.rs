//! Shared bounded-body HTTP request reader, OOM-proof HTTP/2 + HTTP/1.1 server builders,
//! RFC 9113 §8.3.1 `:authority` -> `Host` normalizer, and graceful-drain mTLS listener loop
//! for stateless MSA gateways.

mod budget;
mod h2;
mod server;

pub use budget::{
    BodyBudgetGuard, BodyByteBudget, BodyCollectError, BodyReadError, BudgetedBody,
    collect_budgeted_body, parse_content_length,
};
pub use h2::{Http2Tuning, build_http1_builder, build_http2_builder, normalize_h2_authority_host};
pub use server::{Http1ServerConfig, HttpServerConfig, serve_http, serve_http1};
#[cfg(feature = "http-mtls")]
pub use server::{serve_http_mtls, serve_http1_mtls};

#[cfg(test)]
#[path = "../http_tests.rs"]
mod tests;

#[cfg(test)]
mod h2_tests;

#[cfg(test)]
mod server_tests;

#[cfg(test)]
mod h2_startup_tests;
