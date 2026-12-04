use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
pub(super) fn parse(settings: Settings) -> Result<Policy> {
    if settings.scopes.is_empty()
        || settings.scopes.len() > 8
        || settings.scopes.iter().any(|s| {
            s.is_empty()
                || s.len() > 128
                || s.contains(',')
                || s.chars().any(|c| c.is_whitespace() || c.is_control())
        })
        || settings.policy_csv.len() > 65536
        || settings.default_role.as_ref().is_some_and(|s| !role(s))
    {
        return Err(Error::InvalidArgument(
            "invalid RBAC settings bounds".into(),
        ));
    }
    let mut rules = Vec::new();
    let mut grants = Vec::new();
    let mut roles = BTreeSet::new();
    if let Some(role) = &settings.default_role {
        roles.insert(role.clone());
    }
    for (index, line) in settings.policy_csv.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = || Error::Conflict(format!("invalid RBAC rule on line {}", index + 1).into());
        let owned = fields(line).ok_or_else(invalid)?;
        let fields: Vec<_> = owned.iter().map(String::as_str).collect();
        if fields
            .iter()
            .any(|v| v.is_empty() || v.len() > 8192 || v.chars().any(char::is_control))
            || rules.len() + grants.len() >= 512
        {
            return Err(invalid());
        }
        match fields.as_slice() {
            ["p", subject, resource, action, object, effect] => {
                if subject.len() > 512
                    || resource.len() > 128
                    || action.len() > 128
                    || !matches!(*effect, "allow" | "deny")
                    || [resource, action, object]
                        .iter()
                        .any(|v| v.contains(['?', '[', ']', '{', '}']))
                {
                    return Err(invalid());
                }
                if subject.starts_with("role:") {
                    if !role(subject) {
                        return Err(invalid());
                    }
                    roles.insert(subject.to_string());
                }
                rules.push(Rule {
                    subject: subject.to_string(),
                    resource: resource.to_string(),
                    action: action.to_string(),
                    object: object.to_string(),
                    deny: *effect == "deny",
                });
            }
            ["g", from, to] => {
                if from.len() > 512 || !role(to) {
                    return Err(invalid());
                }
                if from.starts_with("role:") {
                    if !role(from) {
                        return Err(invalid());
                    }
                    roles.insert(from.to_string());
                }
                roles.insert(to.to_string());
                grants.push(Grant {
                    from: from.to_string(),
                    to: to.to_string(),
                });
            }
            _ => return Err(invalid()),
        }
        if roles.len() > 64 {
            return Err(Error::InvalidArgument(
                "RBAC supports at most64 roles".into(),
            ));
        }
    }
    let canonical = serde_json::to_vec(&settings).map_err(Error::backend)?;
    Ok(Policy {
        revision: URL_SAFE_NO_PAD.encode(Sha256::digest(canonical)),
        settings,
        rules,
        grants,
    })
}
fn role(value: &str) -> bool {
    value.starts_with("role:")
        && value.len() > 5
        && value.len() <= 128
        && !value.contains('*')
        && !value.chars().any(char::is_control)
}

// Single-line CSV, including quoted group DNs and doubled quotes; never accept extra columns.
fn fields(mut line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    loop {
        if fields.len() == 6 {
            return None;
        }
        line = line.trim_start();
        let (value, rest) = if let Some(quoted) = line.strip_prefix('"') {
            let mut chars = quoted.chars();
            let mut value = String::new();
            loop {
                match chars.next()? {
                    '"' if chars.as_str().starts_with('"') => {
                        chars.next();
                        value.push('"');
                    }
                    '"' => break,
                    c => value.push(c),
                }
            }
            (value, chars.as_str().trim_start())
        } else {
            let end = line.find(',').unwrap_or(line.len());
            let value = line[..end].trim();
            if value.contains('"') {
                return None;
            }
            (value.to_owned(), &line[end..])
        };
        fields.push(value);
        if rest.is_empty() {
            return Some(fields);
        }
        line = rest.strip_prefix(',')?;
    }
}
