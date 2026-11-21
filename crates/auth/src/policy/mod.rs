//! Resource policies and external-claim mappings, not a local users/groups/roles directory.
use crate::identity::Identity;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub role_arn: String,
    pub issuer: String,
    #[serde(default)]
    pub subjects_any: Vec<String>,
    #[serde(default)]
    pub groups_any: Vec<String>,
    #[serde(default)]
    pub roles_any: Vec<String>,
    #[serde(default)]
    pub allow_any_authenticated: bool,
    #[serde(default)]
    pub console_admin: bool,
    pub enabled: bool,
    pub policy_json: String,
}
impl Mapping {
    pub fn validate(&self) -> Result<()> {
        self.validated_policy().map(drop)
    }
    pub(crate) fn validated_policy(&self) -> Result<Policy> {
        if !valid_role(&self.role_arn)
            || self.issuer.is_empty()
            || self.issuer.len() > 2048
            || self.subjects_any.len() > 64
            || self
                .subjects_any
                .iter()
                .any(|v| v.is_empty() || v.len() > 256)
            || !crate::identity::valid_claims(&self.groups_any)
            || !crate::identity::valid_claims(&self.roles_any)
        {
            return Err(Error::InvalidArgument(
                "invalid external permission mapping",
            ));
        }
        Policy::parse(&self.policy_json)
    }
    pub fn matches(&self, identity: &Identity) -> bool {
        self.enabled
            && self.issuer == identity.issuer
            && (self.allow_any_authenticated
                || self.subjects_any.contains(&identity.subject)
                || identity.groups.iter().any(|g| self.groups_any.contains(g))
                || identity.roles.iter().any(|r| self.roles_any.contains(r)))
    }
}
pub(crate) fn valid_role(role: &str) -> bool {
    role.len() <= 256
        && role.starts_with("arn:aws:iam::")
        && role.contains(":role/")
        && !role.chars().any(char::is_whitespace)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Document {
    #[serde(default)]
    version: Option<String>,
    statement: OneOrMore<Statement>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMore<T> {
    One(T),
    Many(Vec<T>),
}
impl<T> OneOrMore<T> {
    fn slice(&self) -> &[T] {
        match self {
            Self::One(v) => std::slice::from_ref(v),
            Self::Many(v) => v,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Statement {
    #[serde(default)]
    sid: Option<String>,
    effect: Effect,
    action: OneOrMore<String>,
    resource: OneOrMore<String>,
}
#[derive(Deserialize, PartialEq)]
enum Effect {
    Allow,
    Deny,
}
pub struct Policy {
    statements: Vec<Statement>,
}
impl Policy {
    pub fn parse(json: &str) -> Result<Self> {
        if json.len() > 16 * 1024 {
            return Err(Error::InvalidArgument("permission policy exceeds16KiB"));
        }
        let doc: Document = serde_json::from_str(json)
            .map_err(|_| Error::InvalidArgument("invalid or unsupported policy"))?;
        if doc.version.as_deref().is_some_and(|v| v != "2012-10-17") {
            return Err(Error::InvalidArgument("unsupported policy version"));
        }
        let statements = match doc.statement {
            OneOrMore::One(v) => vec![v],
            OneOrMore::Many(v) => v,
        };
        if statements.is_empty() || statements.len() > 64 {
            return Err(Error::InvalidArgument("invalid policy statement count"));
        }
        for s in &statements {
            if s.sid.as_ref().is_some_and(|v| v.len() > 128)
                || s.action.slice().is_empty()
                || s.action.slice().len() > 64
                || s.action
                    .slice()
                    .iter()
                    .any(|a| a.is_empty() || a.len() > 128 || (!a.starts_with("s3:") && a != "*"))
                || s.resource.slice().is_empty()
                || s.resource.slice().len() > 64
                || s.resource
                    .slice()
                    .iter()
                    .any(|r| r.len() > 2048 || (!r.starts_with("arn:aws:s3:::") && r != "*"))
            {
                return Err(Error::InvalidArgument("invalid policy action/resource"));
            }
        }
        Ok(Self { statements })
    }
    pub fn allows(&self, action: &str, resource: &str) -> bool {
        let mut allow = false;
        for s in &self.statements {
            if s.action
                .slice()
                .iter()
                .any(|a| glob(&a.to_ascii_lowercase(), &action.to_ascii_lowercase()))
                && s.resource.slice().iter().any(|r| glob(r, resource))
            {
                if s.effect == Effect::Deny {
                    return false;
                }
                allow = true;
            }
        }
        allow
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
