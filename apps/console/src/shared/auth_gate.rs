//! Shared HTTP Origin/cookie/CSRF checks, tenant boundary guards, and RBAC glob helpers.

use super::error_mapper::{ApiResult, UserApiError};
use auth::rbac::range::EffectiveRule;
use http::{HeaderMap, Method};
use model::{Error, Result};

pub(crate) fn request_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    if raw.len() > 2048 {
        return None;
    }
    let mut found = None;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k == name
        {
            if found.is_some() {
                return None;
            }
            found = Some(v.to_owned());
        }
    }
    found
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn is_mutation_method(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD)
}

pub(crate) fn verify_mutation_origin(
    method: &Method,
    headers: &HeaderMap,
    public_origin: &str,
) -> Result<()> {
    if is_mutation_method(method) {
        let origin = headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if origin != public_origin {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

pub(crate) fn verify_mutation_csrf(
    method: &Method,
    headers: &HeaderMap,
    expected_csrf: &str,
) -> Result<()> {
    if is_mutation_method(method) {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq(csrf.as_bytes(), expected_csrf.as_bytes()) {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

pub(crate) fn check_owner_or_admin(
    is_admin: bool,
    owner: &str,
    principal: &str,
    err_msg: &'static str,
) -> ApiResult<()> {
    if !is_admin && owner != principal {
        return Err(UserApiError::Forbidden(err_msg));
    }
    Ok(())
}

pub(crate) fn eval_effective_rules(
    rules: &[EffectiveRule],
    resource: &str,
    action: &str,
    object: &str,
) -> bool {
    let mut allowed = false;
    for rule in rules {
        if glob_match(&rule.resource, resource)
            && glob_match(&rule.action, action)
            && glob_match(&rule.object, object)
        {
            if rule.effect == "deny" {
                return false;
            }
            if rule.effect == "allow" {
                allowed = true;
            }
        }
    }
    allowed
}

pub(crate) fn rules_can_attempt(rules: &[EffectiveRule], resource: &str, action: &str) -> bool {
    let mut allow = false;
    for rule in rules {
        if glob_match(&rule.resource, resource) && glob_match(&rule.action, action) {
            if rule.effect == "deny" && rule.object == "*" {
                return false;
            }
            if rule.effect == "allow" {
                allow = true;
            }
        }
    }
    allow
}

pub(crate) fn glob_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p = pattern.as_bytes();
    let s = value.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut retry) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            retry = si;
        } else if let Some(st) = star {
            pi = st + 1;
            retry += 1;
            si = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
