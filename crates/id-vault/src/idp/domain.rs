//! Canonical email validation and `allowed_email_domains` allowlist matching.
//!
//! Empty allowlist = allow all valid email domains (`*`). Non-empty allowlists enforce exact
//! domain (`company.com`) or wildcard subdomain (`*.corp.kr`) matching on the canonicalized
//! ASCII domain after the single `@`, rejecting punycode tricks, CRLF/NUL, and multi-`@`.

use model::{Error, Result};

/// Parse and canonicalize an email address (`local@domain`).
///
/// Rejects whitespace, control chars, CRLF, missing/multiple `@`, non-ASCII domains,
/// trailing dots, and invalid DNS labels.
pub fn canonicalize_email(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 320 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(Error::InvalidArgument(
            "email address contains invalid length or control characters".into(),
        ));
    }
    let (local, domain) = trimmed
        .split_once('@')
        .ok_or_else(|| Error::InvalidArgument("email address must contain '@'".into()))?;
    if local.is_empty() || local.len() > 64 || domain.contains('@') {
        return Err(Error::InvalidArgument(
            "invalid email local part or multiple '@' characters".into(),
        ));
    }
    let canon_domain = canonicalize_domain(domain)?;
    let canon_email = format!("{local}@{canon_domain}");
    Ok((canon_email, canon_domain))
}

fn validate_domain_label(label: &str) -> Result<()> {
    let bytes = label.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || bytes[0] == b'-'
        || bytes[bytes.len() - 1] == b'-'
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return Err(Error::InvalidArgument("invalid email domain label".into()));
    }
    Ok(())
}

/// Canonicalize a concrete DNS domain (lowercase ASCII, no punycode `xn--`, no trailing dot).
pub fn canonicalize_domain(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 253
        || lower.starts_with('.')
        || lower.ends_with('.')
        || !lower.is_ascii()
        || !lower.contains('.')
    {
        return Err(Error::InvalidArgument("invalid email domain".into()));
    }
    for label in lower.split('.') {
        if label.starts_with("xn--") {
            return Err(Error::InvalidArgument(
                "punycode email domains are disallowed".into(),
            ));
        }
        validate_domain_label(label)?;
    }
    Ok(lower)
}

/// Canonicalize an allowlist domain pattern (`company.com` or `*.corp.kr`).
pub fn canonicalize_domain_pattern(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("*.") {
        let canon = canonicalize_domain(rest)?;
        Ok(format!("*.{canon}"))
    } else {
        canonicalize_domain(&lower)
    }
}

/// Check whether `email` is permitted by `allowed_domains`.
///
/// Empty `allowed_domains` allows all syntactically valid emails (`*`).
pub fn is_email_allowed(email: &str, allowed_domains: &[String]) -> Result<bool> {
    let (_canon, domain) = canonicalize_email(email)?;
    if allowed_domains.is_empty() {
        return Ok(true);
    }
    for pat in allowed_domains {
        let canon_pat = canonicalize_domain_pattern(pat)?;
        if let Some(suffix) = canon_pat.strip_prefix("*.") {
            if domain.len() > suffix.len()
                && domain.ends_with(suffix)
                && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
            {
                return Ok(true);
            }
        } else if domain == canon_pat {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_allowlist_default_allows_all_and_blocks_spoofing_when_configured() {
        assert!(is_email_allowed("alice@example.com", &[]).unwrap());
        let allowed = vec!["company.com".to_owned(), "*.corp.kr".to_owned()];
        assert!(is_email_allowed("alice@COMPANY.COM", &allowed).unwrap());
        assert!(is_email_allowed("bob@eng.corp.kr", &allowed).unwrap());
        assert!(!is_email_allowed("bob@corp.kr", &allowed).unwrap());
        assert!(!is_email_allowed("evil@notcompany.com", &allowed).unwrap());
        assert!(is_email_allowed("user@company.com@evil.com", &allowed).is_err());
        assert!(is_email_allowed("user@company.com\r\nBcc:evil@x.com", &allowed).is_err());
        assert!(is_email_allowed("user@xn--compny-pta.com", &allowed).is_err());
    }
}
