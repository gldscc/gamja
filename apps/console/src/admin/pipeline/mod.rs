//! Guarded Admin Op pipeline: `Validate -> Preview -> Authorize -> Execute -> Audit/Event`.
//!
//! Centralizes HTTP request verification, 2-step HMAC confirmation signing/verification,
//! bounded direct-agent execution, and BLAKE3 hash-chained audit recording.

mod audit_ring;
mod direct;
mod executor;
mod signer;

pub(in crate::admin) use audit_ring::DirectAuditRing;
pub(in crate::admin) use executor::GuardedOpPipeline;
pub(in crate::admin) use signer::ConfirmationSigner;
