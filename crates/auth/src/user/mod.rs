//! Authenticated user access policy helpers, session-bound AEAD cursors, and shared WebDAV/file storage traits.
mod cursor;

use contracts::authz::Arn;
pub mod remote_files;
pub mod storage;

/// Canonical share actions required on a move source (read + delete).
///
/// Moving a file into a destination path where the caller has read access must
/// require source read permission in addition to source delete and destination
/// write permissions.
pub const FILE_MOVE_SOURCE_ACTIONS: &[&str] = &["get", "delete"];

/// Canonical share subtree actions required when moving a directory over WebDAV.
pub const FILE_MOVE_SUBTREE_ACTIONS: &[&str] = &["get", "list", "delete"];

/// Map a share action token to its canonical IAM action name (`webdav:*`).
pub fn share_iam_action(action: &str) -> Option<&'static str> {
    match action {
        "list" | "share" => Some("webdav:List"),
        "get" | "read" => Some("webdav:Read"),
        "put" | "mkdir" | "write" => Some("webdav:Write"),
        "delete" => Some("webdav:Delete"),
        "lock" => Some("webdav:Lock"),
        _ => None,
    }
}

/// Canonical IAM `(action, resource_arn)` checks required to move or rename a file
/// from `(source_share, source_path)` to `(dest_share, dest_path)`.
pub fn file_move_iam_checks(
    source_share: &str,
    source_path: &str,
    dest_share: &str,
    dest_path: &str,
) -> Vec<(&'static str, String)> {
    let clean_source = source_path.trim_start_matches('/');
    let clean_dest = dest_path.trim_start_matches('/');
    let mut checks = Vec::with_capacity(if dest_share == source_share { 4 } else { 5 });
    checks.push((
        "webdav:List",
        format!("arn:gamja:webdav:::share/{source_share}"),
    ));
    for action in FILE_MOVE_SOURCE_ACTIONS {
        if let Some(iam_action) = share_iam_action(action) {
            let arn = if clean_source.is_empty() {
                format!("arn:gamja:webdav:::share/{source_share}")
            } else {
                format!("arn:gamja:webdav:::share/{source_share}/{clean_source}")
            };
            checks.push((iam_action, arn));
        }
    }
    if dest_share != source_share {
        checks.push((
            "webdav:List",
            format!("arn:gamja:webdav:::share/{dest_share}"),
        ));
    }
    let dest_arn = if clean_dest.is_empty() {
        format!("arn:gamja:webdav:::share/{dest_share}")
    } else {
        format!("arn:gamja:webdav:::share/{dest_share}/{clean_dest}")
    };
    checks.push(("webdav:Write", dest_arn));
    checks
}

/// Effective IAM authorization context for an authenticated browser/WebDAV session.
pub struct Access {
    pub is_admin: bool,
    pub principal: String,
    pub upload_owner: String,
    pub role: Option<String>,
    pub authz_principal: Option<contracts::authz::Principal>,
    pub authorizer: std::sync::Arc<crate::authz::Authorizer>,
    pub registry_only: bool,
    pub revision: Option<String>,
}

impl Access {
    pub fn visible(&self, bucket: &str, key: &str) -> bool {
        self.allows(
            contracts::iam_actions::s3::GET_OBJECT,
            &Arn::s3_object(bucket, key).to_gamja_arn(),
        )
    }

    pub fn allows(&self, action: &str, resource: &str) -> bool {
        if self.registry_only {
            return false;
        }
        if self.is_admin && self.authz_principal.is_none() {
            return true;
        }
        self.authz_principal.as_ref().is_some_and(|p| {
            self.authorizer
                .authorize(p, &crate::authz::AuthzRequest::new(action, resource))
                .is_ok_and(|d| d.is_allow())
        })
    }

    pub fn allows_share(&self, action: &str, share: &str, path: &str) -> bool {
        let Some(iam_action) = share_iam_action(action) else {
            return false;
        };
        let clean = path.trim_start_matches('/');
        if clean.is_empty() {
            self.allows(iam_action, &format!("arn:gamja:webdav:::share/{share}"))
                || self.allows(iam_action, &format!("arn:gamja:webdav:::share/{share}/*"))
        } else {
            self.allows(
                iam_action,
                &format!("arn:gamja:webdav:::share/{share}/{clean}"),
            )
        }
    }

    /// Returns `true` when the caller holds all canonical source permissions to move `path`.
    pub fn allows_file_move_source(&self, share: &str, path: &str) -> bool {
        self.allows_share("share", share, "")
            && FILE_MOVE_SOURCE_ACTIONS
                .iter()
                .all(|action| self.allows_share(action, share, path))
    }

    pub fn allows_container(&self, is_bucket: bool, op: &str, target: &str) -> bool {
        if is_bucket {
            let (action, arn) = match op {
                "list" => (
                    contracts::iam_actions::s3::LIST_ALL_MY_BUCKETS,
                    "*".to_owned(),
                ),
                "get" => (
                    contracts::iam_actions::s3::LIST_BUCKET,
                    Arn::s3_bucket(target).to_gamja_arn(),
                ),
                "create" => (
                    contracts::iam_actions::s3::CREATE_BUCKET,
                    if target == "*" {
                        "*".to_owned()
                    } else {
                        Arn::s3_bucket(target).to_gamja_arn()
                    },
                ),
                "delete" => (
                    contracts::iam_actions::s3::DELETE_BUCKET,
                    Arn::s3_bucket(target).to_gamja_arn(),
                ),
                _ => return false,
            };
            self.allows(action, &arn)
        } else {
            let (action, arn) = match op {
                "list" => ("webdav:List", "*".to_owned()),
                "get" => ("webdav:List", format!("arn:gamja:webdav:::share/{target}")),
                "create" => (
                    "storage:CreateShare",
                    if target == "*" {
                        "*".to_owned()
                    } else {
                        format!("arn:gamja:webdav:::share/{target}")
                    },
                ),
                "delete" => (
                    "storage:DeleteShare",
                    format!("arn:gamja:webdav:::share/{target}"),
                ),
                _ => return false,
            };
            self.allows(action, &arn)
        }
    }

    pub fn allows_registry(&self, action: &str, repo: &str) -> bool {
        let iam_action = match action {
            "catalog" => "registry:Catalog",
            "pull" => "registry:Pull",
            "push" => "registry:Push",
            "delete" => "registry:Delete",
            _ => return false,
        };
        let resource = if action == "catalog" && repo == "*" {
            "arn:gamja:registry:::catalog".to_owned()
        } else {
            format!("arn:gamja:registry:::repository/{repo}")
        };
        self.allows(iam_action, &resource)
    }

    pub fn covers_bucket_read(&self, bucket: &str) -> bool {
        if self.registry_only {
            return false;
        }
        if self.is_admin && self.authz_principal.is_none() {
            return true;
        }
        self.authz_principal.as_ref().is_some_and(|p| {
            self.authorizer
                .covers_prefix_unconditionally(
                    p,
                    contracts::iam_actions::s3::GET_OBJECT,
                    &Arn::s3_object(bucket, "*").to_gamja_arn(),
                )
                .unwrap_or(false)
        })
    }

    pub fn covers_share_read(&self, share_id: &str) -> bool {
        if self.registry_only {
            return false;
        }
        if self.is_admin && self.authz_principal.is_none() {
            return true;
        }
        let target = format!("arn:gamja:webdav:::share/{share_id}/*");
        self.authz_principal.as_ref().is_some_and(|p| {
            self.authorizer
                .covers_prefix_unconditionally(p, "webdav:Read", &target)
                .unwrap_or(false)
                && self
                    .authorizer
                    .covers_prefix_unconditionally(p, "webdav:List", &target)
                    .unwrap_or(false)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Authority, Config,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    };
    use contracts::{
        authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
        table::PlatformTableClient,
        test_support::MemTable,
    };
    use std::{collections::BTreeMap, sync::Arc};

    async fn test_access_with_policy(policy_json: &str) -> Access {
        let mut cfg = Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        let auth = Authority::new(
            PlatformTableClient::from_unified(Arc::new(MemTable::new())),
            cfg,
        )
        .await
        .unwrap();
        let store = auth.authz_store();
        let actor = ActorAuthority::root();
        store
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        let (role, _) = store
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: "move-test".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#.into(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(policy_json.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: role.arn(),
            namespace: "root".into(),
            userid: "sess-1".into(),
            role_name: Some("move-test".into()),
            role_session_name: Some("sess-1".into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some("sess-1".into()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap();
        Access {
            is_admin: false,
            principal: "sess-1".into(),
            upload_owner: "sess-1".into(),
            role: Some(role.arn()),
            authz_principal: Some(principal),
            authorizer: auth.authorizer().clone(),
            registry_only: false,
            revision: None,
        }
    }

    #[test]
    fn file_move_iam_checks_include_source_read_delete_and_destination_write() {
        let same_share =
            file_move_iam_checks("share-a", "private/secret.txt", "share-a", "public/out.txt");
        assert_eq!(
            same_share,
            vec![
                ("webdav:List", "arn:gamja:webdav:::share/share-a".into()),
                (
                    "webdav:Read",
                    "arn:gamja:webdav:::share/share-a/private/secret.txt".into()
                ),
                (
                    "webdav:Delete",
                    "arn:gamja:webdav:::share/share-a/private/secret.txt".into()
                ),
                (
                    "webdav:Write",
                    "arn:gamja:webdav:::share/share-a/public/out.txt".into()
                ),
            ]
        );

        let cross_share = file_move_iam_checks(
            "share-a",
            "/private/secret.txt",
            "share-b",
            "/public/out.txt",
        );
        assert_eq!(
            cross_share,
            vec![
                ("webdav:List", "arn:gamja:webdav:::share/share-a".into()),
                (
                    "webdav:Read",
                    "arn:gamja:webdav:::share/share-a/private/secret.txt".into()
                ),
                (
                    "webdav:Delete",
                    "arn:gamja:webdav:::share/share-a/private/secret.txt".into()
                ),
                ("webdav:List", "arn:gamja:webdav:::share/share-b".into()),
                (
                    "webdav:Write",
                    "arn:gamja:webdav:::share/share-b/public/out.txt".into()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn allows_file_move_source_requires_both_read_and_delete() {
        let delete_only = test_access_with_policy(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"webdav:List","Resource":"arn:gamja:webdav:::share/s1"},
                {"Effect":"Allow","Action":"webdav:Delete","Resource":"arn:gamja:webdav:::share/s1/private/*"}
            ]}"#,
        )
        .await;
        assert!(delete_only.allows_share("delete", "s1", "private/secret.txt"));
        assert!(!delete_only.allows_share("get", "s1", "private/secret.txt"));
        assert!(!delete_only.allows_file_move_source("s1", "private/secret.txt"));

        let read_only = test_access_with_policy(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"webdav:List","Resource":"arn:gamja:webdav:::share/s1"},
                {"Effect":"Allow","Action":"webdav:Read","Resource":"arn:gamja:webdav:::share/s1/private/*"}
            ]}"#,
        )
        .await;
        assert!(!read_only.allows_file_move_source("s1", "private/secret.txt"));

        let read_and_delete = test_access_with_policy(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"webdav:List","Resource":"arn:gamja:webdav:::share/s1"},
                {"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/s1/private/*"}
            ]}"#,
        )
        .await;
        assert!(read_and_delete.allows_file_move_source("s1", "private/secret.txt"));

        let explicit_read_deny = test_access_with_policy(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"webdav:*","Resource":["arn:gamja:webdav:::share/s1","arn:gamja:webdav:::share/s1/*"]},
                {"Effect":"Deny","Action":"webdav:Read","Resource":"arn:gamja:webdav:::share/s1/private/*"}
            ]}"#,
        )
        .await;
        assert!(explicit_read_deny.allows_share("delete", "s1", "private/secret.txt"));
        assert!(!explicit_read_deny.allows_file_move_source("s1", "private/secret.txt"));
    }
}
