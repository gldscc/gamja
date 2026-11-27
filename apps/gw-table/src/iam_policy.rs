//! IAM Policy parser and strict Deny-wins evaluator.

use serde::Deserialize;

/// IAM Policy document supporting explicit `Deny`-wins evaluation across DynamoDB & Vector actions.
#[derive(Clone, Debug)]
pub struct IamPolicy {
    statements: Vec<Statement>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct PolicyDoc {
    #[serde(default)]
    version: Option<String>,
    statement: OneOrMore<RawStatement>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMore<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMore<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(v) => vec![v],
            Self::Many(v) => v,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct RawStatement {
    #[serde(default)]
    sid: Option<String>,
    effect: Effect,
    action: OneOrMore<String>,
    resource: OneOrMore<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Debug)]
struct Statement {
    effect: Effect,
    actions: Vec<String>,
    resources: Vec<String>,
}

impl IamPolicy {
    pub fn from_json(json: &str) -> model::Result<Self> {
        if json.len() > 64 * 1024 {
            return Err(model::Error::InvalidArgument("IAM policy exceeds 64 KiB"));
        }
        let doc: PolicyDoc = serde_json::from_str(json)
            .map_err(|_| model::Error::InvalidArgument("invalid IAM policy JSON"))?;
        if doc.version.as_deref().is_some_and(|v| v != "2012-10-17") {
            return Err(model::Error::InvalidArgument(
                "unsupported IAM policy version",
            ));
        }
        let raw_stmts = doc.statement.into_vec();
        if raw_stmts.is_empty() || raw_stmts.len() > 128 {
            return Err(model::Error::InvalidArgument(
                "IAM policy must have 1..=128 statements",
            ));
        }
        let mut statements = Vec::with_capacity(raw_stmts.len());
        for s in raw_stmts {
            if s.sid.as_ref().is_some_and(|v| v.len() > 256) {
                return Err(model::Error::InvalidArgument("IAM policy Sid too long"));
            }
            let actions: Vec<String> = s
                .action
                .into_vec()
                .into_iter()
                .map(|a| a.to_ascii_lowercase())
                .collect();
            let resources = s.resource.into_vec();
            if actions.is_empty() || resources.is_empty() {
                return Err(model::Error::InvalidArgument(
                    "IAM policy statement requires non-empty Action and Resource",
                ));
            }
            statements.push(Statement {
                effect: s.effect,
                actions,
                resources,
            });
        }
        Ok(Self { statements })
    }

    /// Strict IAM Deny-wins evaluation: any matching `Deny` rejects immediately; else requires >= 1 `Allow`.
    pub fn allows(&self, action: &str, resource: &str) -> bool {
        let action_lower = action.to_ascii_lowercase();
        let mut allowed = false;
        for stmt in &self.statements {
            let action_match = stmt
                .actions
                .iter()
                .any(|pat| glob_match(pat, &action_lower));
            let resource_match = stmt.resources.iter().any(|pat| glob_match(pat, resource));
            if action_match && resource_match {
                if stmt.effect == Effect::Deny {
                    return false;
                }
                allowed = true;
            }
        }
        allowed
    }
}

pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let (mut p, mut t, mut star, mut checkpoint) = (0, 0, None, 0);
    while let Some(tc) = text[t..].chars().next() {
        match pattern[p..].chars().next() {
            Some(pc) if pc == '?' || pc == tc => {
                p += pc.len_utf8();
                t += tc.len_utf8();
            }
            Some('*') => {
                star = Some(p);
                p += 1;
                checkpoint = t;
            }
            _ => {
                let Some(pos) = star else {
                    return false;
                };
                let Some(ch) = text[checkpoint..].chars().next() else {
                    return false;
                };
                checkpoint += ch.len_utf8();
                t = checkpoint;
                p = pos + 1;
            }
        }
    }
    while pattern[p..].starts_with('*') {
        p += 1;
    }
    p == pattern.len()
}
