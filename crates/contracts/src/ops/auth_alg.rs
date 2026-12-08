#![forbid(unsafe_code)]
//! Canonical Workload OIDC JWT signature algorithm allowlist (SSOT).

use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Canonical asymmetric JWT signature algorithms accepted for Workload OIDC tokens.
///
/// Single Source of Truth for wire names shared between `contracts` validation and
/// `auth` runtime JWT verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkloadOidcAlgorithm {
    RS256,
    RS384,
    RS512,
    ES256,
    ES384,
    EdDSA,
}

impl WorkloadOidcAlgorithm {
    /// Exhaustive canonical list of accepted Workload OIDC JWT algorithms.
    pub const ALL: &'static [Self] = &[
        Self::RS256,
        Self::RS384,
        Self::RS512,
        Self::ES256,
        Self::ES384,
        Self::EdDSA,
    ];

    /// Parse a canonical wire algorithm name (exact case-sensitive match).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "RS256" => Ok(Self::RS256),
            "RS384" => Ok(Self::RS384),
            "RS512" => Ok(Self::RS512),
            "ES256" => Ok(Self::ES256),
            "ES384" => Ok(Self::ES384),
            "EdDSA" => Ok(Self::EdDSA),
            _ => Err(Error::InvalidArgument(
                "unsupported workload OIDC allowed algorithm".into(),
            )),
        }
    }

    /// Canonical wire name for this algorithm.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::EdDSA => "EdDSA",
        }
    }
}

/// Maximum number of allowed algorithms per Workload OIDC issuer (bounded by the canonical allowlist).
pub const MAX_WORKLOAD_OIDC_ALGORITHMS: usize = WorkloadOidcAlgorithm::ALL.len();
