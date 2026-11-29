#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/recovery.rs"]
mod recovery;
#[path = "integration/safety.rs"]
mod safety;
#[path = "integration/support/mod.rs"]
mod support;
