//! Pure, storage-agnostic IAM principal minting and policy evaluation helpers for `id-vault`.
//!
//! Keeps `Principal::authenticated` and `contracts::authz::evaluate` within the canonical
//! `crates/auth/src/authz/` allowlisted boundary while avoiding any `StateStore` dependency.

use contracts::authz::{
    AuthenticatedPrincipalSpec, CompiledPolicy, Decision, EffectiveSet, EffectiveSetInput, NoTrace,
    Principal, RequestContext, evaluate, evaluate_trust_policy,
};
use model::Result;

/// Mint a validated [`Principal`] from an authenticated principal specification.
pub fn mint_principal(spec: AuthenticatedPrincipalSpec) -> Result<Principal> {
    Principal::authenticated(spec)
}

/// Evaluate a pre-assembled [`EffectiveSetInput`] against [`RequestContext`] without storage coupling.
pub fn evaluate_policies(input: EffectiveSetInput, ctx: &RequestContext<'_>) -> Result<Decision> {
    let effective = EffectiveSet::build(input)?;
    Ok(evaluate(&effective, ctx, &mut NoTrace))
}

/// Evaluate a compiled role trust policy document against [`RequestContext`].
pub fn evaluate_trust(trust: &CompiledPolicy, doc_id: &str, ctx: &RequestContext<'_>) -> Decision {
    evaluate_trust_policy(trust, doc_id, ctx, &mut NoTrace)
}
