use serde::Deserialize;

/// Supported identity-policy subset. Conditions, principals and negated fields are rejected.
#[derive(Clone)]
pub struct Policy {
    statements: Vec<Statement>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Document {
    version: Option<String>,
    statement: OneOrMore<Statement>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum OneOrMore<T> {
    One(T),
    Many(Vec<T>),
}
impl<T> OneOrMore<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Statement {
    sid: Option<String>,
    effect: Effect,
    action: OneOrMore<String>,
    resource: OneOrMore<String>,
}
#[derive(Clone, Copy, Deserialize, PartialEq)]
enum Effect {
    Allow,
    Deny,
}

impl Policy {
    pub fn from_json(json: &str) -> model::Result<Self> {
        if json.len() > 64 * 1024 {
            return Err(model::Error::InvalidArgument("S3 policy exceeds 64 KiB"));
        }
        let document: Document = serde_json::from_str(json).map_err(|_| {
            model::Error::InvalidArgument("invalid or unsupported S3 policy fields")
        })?;
        if document
            .version
            .as_deref()
            .is_some_and(|version| version != "2012-10-17")
        {
            return Err(model::Error::InvalidArgument(
                "unsupported S3 policy version",
            ));
        }
        let mut statements = document.statement.into_vec();
        if statements.is_empty() || statements.len() > 128 {
            return Err(model::Error::InvalidArgument(
                "S3 policy requires 1..=128 statements",
            ));
        }
        for statement in &mut statements {
            if statement.sid.as_ref().is_some_and(|sid| sid.len() > 256) {
                return Err(model::Error::InvalidArgument("S3 policy Sid too long"));
            }
            let actions = match &mut statement.action {
                OneOrMore::One(action) => std::slice::from_mut(action),
                OneOrMore::Many(actions) => actions.as_mut_slice(),
            };
            if actions.is_empty() || actions.len() > 128 {
                return Err(model::Error::InvalidArgument(
                    "invalid S3 policy action count",
                ));
            }
            for action in actions {
                action.make_ascii_lowercase();
                if action.len() > 128 || !(action.starts_with("s3:") || action == "*") {
                    return Err(model::Error::InvalidArgument("unsupported policy action"));
                }
            }
            let resources = match &statement.resource {
                OneOrMore::One(resource) => std::slice::from_ref(resource),
                OneOrMore::Many(resources) => resources.as_slice(),
            };
            if resources.is_empty()
                || resources.len() > 128
                || resources.iter().any(|resource| {
                    resource.len() > 4096
                        || !(resource.starts_with("arn:aws:s3:::") || resource == "*")
                })
            {
                return Err(model::Error::InvalidArgument("invalid S3 policy resource"));
            }
        }
        Ok(Self { statements })
    }

    pub(crate) fn allows(&self, action: &str, resource: &str) -> bool {
        let action = action.to_ascii_lowercase();
        let mut allowed = false;
        for statement in &self.statements {
            let actions = match &statement.action {
                OneOrMore::One(value) => std::slice::from_ref(value),
                OneOrMore::Many(values) => values.as_slice(),
            };
            let resources = match &statement.resource {
                OneOrMore::One(value) => std::slice::from_ref(value),
                OneOrMore::Many(values) => values.as_slice(),
            };
            if actions.iter().any(|pattern| glob(pattern, &action))
                && resources.iter().any(|pattern| glob(pattern, resource))
            {
                if statement.effect == Effect::Deny {
                    return false;
                }
                allowed = true;
            }
        }
        allowed
    }
}

fn glob(pattern: &str, text: &str) -> bool {
    let (mut p, mut t, mut star, mut checkpoint) = (0, 0, None, 0);
    while t < text.len() {
        let pc = pattern[p..].chars().next();
        let tc = text[t..].chars().next().unwrap();
        if pc == Some('?') || pc == Some(tc) {
            p += pc.unwrap().len_utf8();
            t += tc.len_utf8();
        } else if pc == Some('*') {
            star = Some(p);
            p += 1;
            checkpoint = t;
        } else if let Some(position) = star {
            if checkpoint >= text.len() {
                return false;
            }
            checkpoint += text[checkpoint..].chars().next().unwrap().len_utf8();
            t = checkpoint;
            p = position + 1;
        } else {
            return false;
        }
    }
    while pattern[p..].starts_with('*') {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deny_wins_and_unsupported_constructs_are_rejected() {
        let policy=Policy::from_json(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::bucket/*"},{"Effect":"Deny","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::bucket/private/*"}]}"#).unwrap();
        assert!(policy.allows("s3:GetObject", "arn:aws:s3:::bucket/public/file"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::bucket/private/file"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::other/file"));
        assert!(
            Policy::from_json(
                r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{}}}"#
            )
            .is_err()
        );
        assert!(
            Policy::from_json(
                r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":"*"}}"#
            )
            .is_err()
        );
        assert!(glob("a/*/?.txt", "a/long/path/감.txt"));
    }
}
