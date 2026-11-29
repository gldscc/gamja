#![forbid(unsafe_code)]
//! S3 protocol adapter. Storage state is accessed only through ObjectService.

pub mod authentication;
pub mod bucket;
pub mod multipart;
pub mod object;
pub mod server;

pub use authentication::policy::Policy;
pub use authentication::provider::{CredentialProvider, RequestCredential, SigningCredential};
pub use server::{Config, Credential, Gateway, MemoryReserve, PersistentState};
