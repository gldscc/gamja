//! Guarded Admin Op pipeline: `Validate -> Preview -> Authorize -> Execute -> Audit/Event`.
//!
//! Centralizes HTTP admin request verification (Origin, session, admin role, constant-time CSRF),
//! 2-step HMAC confirmation signing/verification, bounded direct-agent execution, and BLAKE3
//! hash-chained audit recording.

mod audit_ring;
mod direct;
mod executor;
mod signer;

pub(in crate::admin) use audit_ring::DirectAuditRing;
pub(in crate::admin) use executor::GuardedOpPipeline;
pub(in crate::admin) use signer::ConfirmationSigner;

use crate::shared::auth_gate::{request_cookie, verify_mutation_csrf, verify_mutation_origin};
use auth::Authority;
use http::{HeaderMap, Method};
use model::{Error, Result};

/// Verified console administrator identity extracted from HTTP Origin + session + CSRF checks.
pub struct AdminHttpAuth {
    pub principal: String,
}

/// Shared HTTP admin gate for Console API routes:
/// enforces Origin (on `POST`), valid admin session, and constant-time CSRF verification.
pub async fn authorize_admin_http(
    authority: &Authority,
    method: &Method,
    headers: &HeaderMap,
    public_origin: &str,
) -> Result<AdminHttpAuth> {
    verify_mutation_origin(method, headers, public_origin)?;

    let cookie = request_cookie(headers, "gamja_session").unwrap_or_default();
    let session = authority.console_session(&cookie).await?;
    if !session.is_admin {
        return Err(Error::Unauthorized);
    }

    verify_mutation_csrf(method, headers, &session.csrf_token)?;

    Ok(AdminHttpAuth {
        principal: session.principal,
    })
}
