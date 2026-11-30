//! Bounded Argo-style p/g rules. Claims never become roles without an explicit grant.
mod claims;
mod parse;
pub mod range;
#[cfg(test)]
mod tests;
use crate::identity::Identity;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "scopes")]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub default_role: Option<String>,
    #[serde(default)]
    pub policy_csv: String,
}
fn scopes() -> Vec<String> {
    vec!["groups".into()]
}
#[derive(Clone)]
struct Rule {
    subject: String,
    resource: String,
    action: String,
    object: String,
    deny: bool,
}
#[derive(Clone)]
struct Grant {
    from: String,
    to: String,
}
pub struct Policy {
    settings: Settings,
    rules: Vec<Rule>,
    grants: Vec<Grant>,
    revision: String,
}
pub struct Access {
    policy: Arc<Policy>,
    subjects: BTreeMap<String, Vec<String>>,
    roles: BTreeSet<String>,
}
impl Policy {
    pub fn new(settings: Settings) -> Result<Self> {
        parse::parse(settings)
    }
    pub fn scopes(&self) -> &[String] {
        &self.settings.scopes
    }
    pub fn settings(&self) -> &Settings {
        &self.settings
    }
    pub fn revision(&self) -> &str {
        &self.revision
    }
    pub(crate) fn capture(
        &self,
        extra: &BTreeMap<String, serde_json::Value>,
    ) -> Result<BTreeMap<String, Vec<String>>> {
        claims::capture(self.scopes(), extra)
    }
    pub fn bind(self: &Arc<Self>, identity: &Identity) -> Access {
        let mut subjects = BTreeMap::new();
        subjects.insert("sub".into(), vec![identity.subject.clone()]);
        for scope in self.scopes() {
            let values = match scope.as_str() {
                "groups" => identity.groups.clone(),
                "roles" => identity.roles.clone(),
                "sub" => continue,
                _ => identity.claims.get(scope).cloned().unwrap_or_default(),
            };
            subjects.insert(scope.clone(), values);
        }
        let mut access = Access {
            policy: self.clone(),
            subjects,
            roles: BTreeSet::new(),
        };
        if let Some(role) = &self.settings.default_role {
            access.roles.insert(role.clone());
        }
        loop {
            let mut changed = false;
            for grant in &self.grants {
                if access.subject(&grant.from) {
                    changed |= access.roles.insert(grant.to.clone());
                }
            }
            if !changed {
                break;
            }
        }
        access
    }
}
impl Access {
    fn subject(&self, selector: &str) -> bool {
        if selector.starts_with("role:") {
            return self.roles.contains(selector);
        }
        if let Some((scope, values)) = self
            .subjects
            .iter()
            .filter(|(scope, _)| {
                selector.starts_with(scope.as_str())
                    && selector.as_bytes().get(scope.len()) == Some(&b':')
            })
            .max_by_key(|(scope, _)| scope.len())
        {
            return values.iter().any(|v| v == &selector[scope.len() + 1..]);
        }
        self.subjects.values().flatten().any(|v| v == selector)
    }
    pub fn could_allow(&self, resource: &str, action: &str) -> bool {
        let mut potential = false;
        for rule in &self.policy.rules {
            if self.subject(&rule.subject)
                && glob(&rule.resource, resource)
                && glob(&rule.action, action)
            {
                if rule.deny && rule.object.chars().all(|c| c == '*') {
                    return false;
                }
                if !rule.deny {
                    potential = true;
                }
            }
        }
        potential
    }
    pub fn roles(&self) -> impl Iterator<Item = &str> {
        self.roles.iter().map(String::as_str)
    }
    pub fn revision(&self) -> &str {
        self.policy.revision()
    }
    pub fn effective_rules(&self) -> Vec<range::EffectiveRule> {
        self.policy
            .rules
            .iter()
            .filter(|rule| self.subject(&rule.subject))
            .map(|rule| range::EffectiveRule {
                resource: rule.resource.clone(),
                action: rule.action.clone(),
                object: rule.object.clone(),
                effect: if rule.deny { "deny" } else { "allow" }.into(),
                source: rule.subject.clone(),
            })
            .collect()
    }
    pub(crate) fn rules_matching_subject(
        &self,
        resource: &str,
    ) -> impl Iterator<Item = (&str, &str, bool, &str)> {
        self.policy.rules.iter().filter_map(move |rule| {
            if self.subject(&rule.subject) && glob(&rule.resource, resource) {
                Some((
                    rule.action.as_str(),
                    rule.object.as_str(),
                    rule.deny,
                    rule.subject.as_str(),
                ))
            } else {
                None
            }
        })
    }
    fn rule_decision(&self, resource: &str, action: &str, object: &str) -> (bool, bool) {
        if resource.len() > 128 || action.len() > 128 || object.len() > 8192 {
            return (false, true);
        }
        let mut allowed = false;
        for rule in &self.policy.rules {
            if self.subject(&rule.subject)
                && glob(&rule.resource, resource)
                && glob(&rule.action, action)
                && glob(&rule.object, object)
            {
                if rule.deny {
                    return (false, true);
                }
                allowed = true;
            }
        }
        (allowed, false)
    }

    pub fn allows(&self, resource: &str, action: &str, object: &str) -> bool {
        let (allowed, denied) = self.rule_decision(resource, action, object);
        allowed && !denied
    }

    fn has_explicit_deny(&self, resource: &str, action: &str, object: &str) -> bool {
        self.rule_decision(resource, action, object).1
    }
    pub(crate) fn subtree(&self, resource: &str, action: &str, prefix: &str) -> bool {
        let mut allow = false;
        for rule in &self.policy.rules {
            if !self.subject(&rule.subject)
                || !glob(&rule.resource, resource)
                || !glob(&rule.action, action)
            {
                continue;
            }
            if rule.deny {
                let (fixed, _) = rule.object.split_once('*').unwrap_or((&rule.object, ""));
                if fixed.starts_with(prefix) || prefix.starts_with(fixed) {
                    return false;
                }
            } else if covers_prefix(&rule.object, prefix) {
                allow = true;
            }
        }
        allow
    }
    pub(crate) fn can_attempt(&self, resource: &str, action: &str) -> bool {
        let mut allow = false;
        for rule in &self.policy.rules {
            if self.subject(&rule.subject)
                && glob(&rule.resource, resource)
                && glob(&rule.action, action)
            {
                if rule.deny && rule.object == "*" {
                    return false;
                }
                allow |= !rule.deny;
            }
        }
        allow
    }
    // S3's list authorization port has no per-entry filter. Require a whole-bucket grant there;
    // the web catalog separately filters each row and seals cursors for scoped viewers.
    fn whole_bucket(&self, bucket: &str) -> bool {
        let mut allow = false;
        let prefix = format!("{bucket}/");
        for rule in &self.policy.rules {
            if !self.subject(&rule.subject)
                || !glob(&rule.resource, "objects")
                || !glob(&rule.action, "get")
            {
                continue;
            }
            if rule.deny {
                let (fixed, _) = rule.object.split_once('*').unwrap_or((&rule.object, ""));
                // Disjoint literal prefixes cannot cover a key in this bucket.
                if fixed.starts_with(&prefix) || prefix.starts_with(fixed) {
                    return false;
                }
                continue;
            }
            if rule.object == "*"
                || rule
                    .object
                    .strip_prefix(&prefix)
                    .is_some_and(|tail| !tail.is_empty() && tail.bytes().all(|b| b == b'*'))
            {
                allow = true;
            }
        }
        allow
    }
    pub fn s3(&self, action: &str, resource: &str, protocol_list: bool) -> bool {
        if action == "s3:ListAllMyBuckets" {
            let mut allow = false;
            for rule in &self.policy.rules {
                if self.subject(&rule.subject)
                    && glob(&rule.resource, "buckets")
                    && glob(&rule.action, "get")
                {
                    if rule.deny {
                        return false;
                    }
                    if rule.object == "*" {
                        allow = true;
                    }
                }
            }
            return allow;
        }
        let Some(object) = resource.strip_prefix("arn:aws:s3:::") else {
            return false;
        };
        match action {
            "s3:ListBucket" => {
                self.allows("buckets", "get", object)
                    && (!protocol_list || self.whole_bucket(object))
            }
            "s3:CreateBucket" => self.allows("buckets", "create", object),
            "s3:DeleteBucket" => self.allows("buckets", "delete", object),
            "s3:GetBucketLocation" => self.allows("buckets", "get", object),
            "s3:ListBucketMultipartUploads" => {
                self.allows("buckets", "get", object) && self.whole_bucket(object)
            }
            "s3:ListMultipartUploadParts" => self.allows("objects", "put", object),
            "s3:GetObject" | "s3:HeadObject" => self.allows("objects", "get", object),
            "s3:PutObject" | "s3:AbortMultipartUpload" => self.allows("objects", "put", object),
            "s3:DeleteObject" => self.allows("objects", "delete", object),
            _ => false,
        }
    }

    /// Evaluate RBAC permissions across S3, DynamoDB, GamjaVector, and STS service actions.
    pub fn service_action(&self, action: &str, resource: &str, protocol_list: bool) -> bool {
        if action.len() > 128 || resource.len() > 4096 {
            return false;
        }
        let Some((service, op)) = action.split_once(':') else {
            return false;
        };
        if service.eq_ignore_ascii_case("s3") {
            let s3_action = if action.starts_with("s3:") {
                action
            } else {
                let Some(canonical) = canonical_s3_action(op) else {
                    return false;
                };
                canonical
            };
            return self.s3(s3_action, resource, protocol_list);
        }
        if service.eq_ignore_ascii_case("dynamodb") {
            let Some(rbac_action) = dynamodb_rbac_action(op) else {
                return false;
            };
            let Some(object) = extract_table_object(resource, false) else {
                return false;
            };
            return self.allows("tables", rbac_action, object);
        }
        if service.eq_ignore_ascii_case("gamjavector") {
            let Some(rbac_action) = gamjavector_rbac_action(op) else {
                return false;
            };
            let Some(object) = extract_table_object(resource, true) else {
                return false;
            };
            if self.has_explicit_deny("vectors", rbac_action, object)
                || self.has_explicit_deny("tables", rbac_action, object)
            {
                return false;
            }
            return self.allows("vectors", rbac_action, object)
                || self.allows("tables", rbac_action, object);
        }
        if service.eq_ignore_ascii_case("sts") {
            if op.eq_ignore_ascii_case("AssumeRole") {
                return !resource.is_empty() && self.allows("credentials", "create", resource);
            }
            if op.eq_ignore_ascii_case("GetCallerIdentity") {
                return true;
            }
            return false;
        }
        false
    }
}
use model::pattern::glob_star_match as glob;

fn canonical_s3_action(op: &str) -> Option<&'static str> {
    if op.eq_ignore_ascii_case("ListAllMyBuckets") {
        Some("s3:ListAllMyBuckets")
    } else if op.eq_ignore_ascii_case("ListBucket") {
        Some("s3:ListBucket")
    } else if op.eq_ignore_ascii_case("CreateBucket") {
        Some("s3:CreateBucket")
    } else if op.eq_ignore_ascii_case("DeleteBucket") {
        Some("s3:DeleteBucket")
    } else if op.eq_ignore_ascii_case("GetBucketLocation") {
        Some("s3:GetBucketLocation")
    } else if op.eq_ignore_ascii_case("ListBucketMultipartUploads") {
        Some("s3:ListBucketMultipartUploads")
    } else if op.eq_ignore_ascii_case("ListMultipartUploadParts") {
        Some("s3:ListMultipartUploadParts")
    } else if op.eq_ignore_ascii_case("GetObject") {
        Some("s3:GetObject")
    } else if op.eq_ignore_ascii_case("HeadObject") {
        Some("s3:HeadObject")
    } else if op.eq_ignore_ascii_case("PutObject") {
        Some("s3:PutObject")
    } else if op.eq_ignore_ascii_case("AbortMultipartUpload") {
        Some("s3:AbortMultipartUpload")
    } else if op.eq_ignore_ascii_case("DeleteObject") {
        Some("s3:DeleteObject")
    } else {
        None
    }
}

fn dynamodb_rbac_action(op: &str) -> Option<&'static str> {
    if op.eq_ignore_ascii_case("CreateTable") {
        Some("create")
    } else if op.eq_ignore_ascii_case("DeleteTable") || op.eq_ignore_ascii_case("DeleteItem") {
        Some("delete")
    } else if op.eq_ignore_ascii_case("PutItem")
        || op.eq_ignore_ascii_case("UpdateItem")
        || op.eq_ignore_ascii_case("UpdateTable")
        || op.eq_ignore_ascii_case("BatchWriteItem")
        || op.eq_ignore_ascii_case("TransactWriteItems")
    {
        Some("put")
    } else if op.eq_ignore_ascii_case("DescribeTable")
        || op.eq_ignore_ascii_case("ListTables")
        || op.eq_ignore_ascii_case("GetItem")
        || op.eq_ignore_ascii_case("Query")
        || op.eq_ignore_ascii_case("Scan")
        || op.eq_ignore_ascii_case("BatchGetItem")
    {
        Some("get")
    } else {
        None
    }
}

fn gamjavector_rbac_action(op: &str) -> Option<&'static str> {
    if op.eq_ignore_ascii_case("Query")
        || op.eq_ignore_ascii_case("QueryVectors")
        || op.eq_ignore_ascii_case("HybridSearch")
        || op.eq_ignore_ascii_case("MultiVectorSearch")
        || op.eq_ignore_ascii_case("Search")
        || op.eq_ignore_ascii_case("GetVectors")
        || op.eq_ignore_ascii_case("DescribeIndex")
        || op.eq_ignore_ascii_case("ListIndexes")
    {
        Some("get")
    } else if op.eq_ignore_ascii_case("CompactVectors")
        || op.eq_ignore_ascii_case("UpsertVectors")
        || op.eq_ignore_ascii_case("PutVectors")
        || op.eq_ignore_ascii_case("UpdateVectors")
    {
        Some("put")
    } else if op.eq_ignore_ascii_case("CreateIndex") {
        Some("create")
    } else if op.eq_ignore_ascii_case("DeleteVectors") || op.eq_ignore_ascii_case("DeleteIndex") {
        Some("delete")
    } else {
        None
    }
}

fn extract_table_object(resource: &str, allow_vector_arn: bool) -> Option<&str> {
    if resource == "*" {
        return Some("*");
    }
    if let Some(rest) = resource.strip_prefix("arn:aws:dynamodb:") {
        let (region, after_region) = rest.split_once(':')?;
        let (account, table) = after_region.split_once(":table/")?;
        if region.contains('/') || account.contains('/') || table.is_empty() {
            return None;
        }
        return Some(table);
    }
    if allow_vector_arn && let Some(rest) = resource.strip_prefix("arn:aws:gamjavector:") {
        let (region, after_region) = rest.split_once(':')?;
        let (account, tail) = after_region.split_once(':')?;
        if region.contains('/') || account.contains('/') || tail.is_empty() {
            return None;
        }
        let target = tail.split_once('/').map_or(tail, |(_, name)| name);
        return (!target.is_empty()).then_some(target);
    }
    None
}

pub fn operation(
    name: &str,
    group: &str,
    device: Option<u64>,
) -> Option<(&'static str, &'static str, String)> {
    match name {
        "grow" | "replace" | "remove" => Some((
            "devices",
            match name {
                "grow" => "grow",
                "replace" => "replace",
                _ => "delete",
            },
            format!("{group}/{}", device.filter(|id| *id <= u32::MAX as u64)?),
        )),
        "join" => Some(("devices", "create", format!("{group}/new"))),
        "analyze" => Some(("system", "analyze", group.into())),
        "plan_placement" => Some(("system", "get", "placement".into())),
        "restart" => Some(("system", "restart", "owner".into())),
        "drain" => Some(("system", "drain", "owner".into())),
        "handoff" => Some(("system", "handoff", "owner".into())),
        "join_token_issue" => Some(("cluster", "create", "join_tokens".into())),
        "join_token_revoke" => Some(("cluster", "delete", "join_tokens".into())),
        "node_cordon" => Some(("nodes", "cordon", group.into())),
        "node_uncordon" => Some(("nodes", "uncordon", group.into())),
        "node_drain" => Some(("nodes", "drain", group.into())),
        "node_maintenance" => Some(("nodes", "maintenance", group.into())),
        "repl_step_down" => Some(("replication", "step_down", group.into())),
        "repl_promote" => Some(("replication", "promote", group.into())),
        "repl_reconcile" => Some(("replication", "reconcile", group.into())),
        "gc_trigger" => Some(("storage", "gc", group.into())),
        "audit_list" => Some(("audit", "get", "log".into())),
        "seal_segment" => Some(("storage", "seal", group.into())),
        "device_op" => Some(("devices", "manage", group.into())),
        _ => None,
    }
}

fn covers_prefix(pattern: &str, prefix: &str) -> bool {
    let p = pattern.as_bytes();
    let mut states = vec![false; p.len() + 1];
    states[0] = true;
    for i in 0..p.len() {
        if states[i] && p[i] == b'*' {
            states[i + 1] = true;
        }
    }
    for b in prefix.bytes() {
        let mut next = vec![false; states.len()];
        for i in 0..p.len() {
            if states[i] {
                if p[i] == b'*' {
                    next[i] = true;
                } else if p[i] == b {
                    next[i + 1] = true;
                }
            }
        }
        for i in 0..p.len() {
            if next[i] && p[i] == b'*' {
                next[i + 1] = true;
            }
        }
        states = next;
    }
    (0..p.len()).any(|i| states[i] && p[i..].iter().all(|b| *b == b'*'))
}

#[cfg(test)]
mod service_action_tests {
    use super::*;

    fn bound_access(csv: &str) -> Access {
        let policy = Arc::new(
            Policy::new(Settings {
                scopes: vec!["groups".into()],
                default_role: None,
                policy_csv: csv.into(),
            })
            .unwrap(),
        );
        let id = Identity {
            issuer: "https://idp.example".into(),
            subject: "alice".into(),
            groups: vec!["devs".into()],
            ..Identity::default()
        };
        policy.bind(&id)
    }

    #[test]
    fn service_action_routes_s3_dynamodb_vector_and_sts() {
        let access = bound_access(
            "g, groups:devs, role:app\n\
             p, role:app, buckets, get, data, allow\n\
             p, role:app, objects, get, data/*, allow\n\
             p, role:app, tables, get, orders_*, allow\n\
             p, role:app, tables, put, orders_pub, allow\n\
             p, role:app, tables, create, orders_*, allow\n\
             p, role:app, tables, delete, orders_tmp, allow\n\
             p, role:app, tables, get, orders_secret, deny\n\
             p, role:app, vectors, get, docs, allow\n\
             p, role:app, vectors, get, orders_priv, deny\n\
             p, role:app, credentials, create, arn:aws:iam::123456789012:role/target-*, allow",
        );

        assert!(access.service_action("s3:GetObject", "arn:aws:s3:::data/x", true));
        assert!(access.service_action("S3:GetObject", "arn:aws:s3:::data/x", true));
        assert!(!access.service_action("s3:PutObject", "arn:aws:s3:::data/x", true));

        assert!(access.service_action(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_pub",
            true
        ));
        assert!(access.service_action(
            "DynamoDB:PutItem",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_pub",
            true
        ));
        assert!(access.service_action(
            "dynamodb:CreateTable",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_new",
            true
        ));
        assert!(access.service_action(
            "dynamodb:DeleteItem",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_tmp",
            true
        ));
        assert!(!access.service_action(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_secret",
            true
        ));
        assert!(!access.service_action("dynamodb:ListTables", "*", true));

        assert!(access.service_action(
            "gamjavector:QueryVectors",
            "arn:aws:gamjavector:us-east-1:0:index/docs",
            true
        ));
        assert!(access.service_action(
            "gamjavector:HybridSearch",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_pub",
            true
        ));
        // Explicit deny on vectors beats allow on tables, and explicit deny on tables beats vectors.
        assert!(!access.service_action(
            "gamjavector:QueryVectors",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_priv",
            true
        ));
        assert!(!access.service_action(
            "gamjavector:QueryVectors",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders_secret",
            true
        ));

        assert!(access.service_action(
            "sts:AssumeRole",
            "arn:aws:iam::123456789012:role/target-a",
            true
        ));
        assert!(!access.service_action(
            "sts:AssumeRole",
            "arn:aws:iam::123456789012:role/forbidden",
            true
        ));
        assert!(access.service_action("sts:GetCallerIdentity", "*", true));
        assert!(!access.service_action("ec2:RunInstances", "*", true));
    }
}
