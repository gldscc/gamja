//! JWKS decoding delegated to canonical [`pki::jwks::parse_jwks`].

use super::CachedKey;
use jsonwebtoken::Algorithm;
use model::Result;

pub(super) fn parse(bytes: &[u8], allowed_algorithms: &[Algorithm]) -> Result<Vec<CachedKey>> {
    pki::jwks::parse_jwks(bytes, allowed_algorithms)
}
