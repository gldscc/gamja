//! Bounded, permission-filtered prefix pages. No data-sized folder set or cursor history.
use super::catalog::{Catalog, Entry, Page};
use auth::user::Access;
use model::{Error, Result};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct Listing {
    pub objects: Vec<Entry>,
    pub prefixes: Vec<String>,
    pub next_cursor: Option<String>,
}
pub(crate) fn list(
    catalog: &dyn Catalog,
    access: &Access,
    bucket: &str,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    folders: bool,
) -> Result<Listing> {
    if !folders {
        let mut page = catalog.list(bucket, prefix, after, limit)?;
        validate(&page, limit)?;
        page.objects.retain(|o| access.visible(bucket, &o.key));
        return Ok(Listing {
            objects: page.objects,
            prefixes: Vec::new(),
            next_cursor: page.next_cursor,
        });
    }
    let mut result = Listing {
        objects: Vec::new(),
        prefixes: Vec::new(),
        next_cursor: None,
    };
    let mut position = after.map(str::to_owned);
    let mut scanned = 0;
    loop {
        let page = catalog.list(bucket, prefix, position.as_deref(), 64)?;
        validate(&page, 64)?;
        let mut previous = position.as_deref();
        for o in &page.objects {
            if !o.key.starts_with(prefix) || previous.is_some_and(|p| o.key.as_str() <= p) {
                return Err(Error::Corruption(
                    "catalog keys must increase within the requested prefix".into(),
                ));
            }
            previous = Some(&o.key);
        }
        let Some(last) = page.objects.last() else {
            if page.next_cursor.is_some() {
                return Err(Error::Corruption("catalog cursor without rows".into()));
            }
            return Ok(result);
        };
        let last_key = last.key.clone();
        for o in page.objects {
            scanned += 1;
            if position.as_ref().is_none_or(|p| o.key > *p) {
                position = Some(o.key.clone());
                // Filter first: a denied key must not expose its parent folder name.
                if access.visible(bucket, &o.key) {
                    if let Some(slash) = o.key[prefix.len()..].find('/') {
                        let folder = o.key[..prefix.len() + slash + 1].to_owned();
                        position = Some(prefix_upper_bound(&folder));
                        result.prefixes.push(folder);
                    } else {
                        result.objects.push(o);
                    }
                }
            }
            if result.objects.len() + result.prefixes.len() >= limit || scanned >= 256 {
                if position.as_ref().is_some_and(|p| last_key > *p) || page.next_cursor.is_some() {
                    result.next_cursor = position;
                }
                return Ok(result);
            }
        }
        if page.next_cursor.is_none() {
            return Ok(result);
        }
    }
}
fn validate(page: &Page, limit: usize) -> Result<()> {
    if page.objects.len() > limit
        || page.objects.iter().any(|o| {
            o.key.is_empty()
                || o.key.len() > 4096
                || o.version.as_ref().is_some_and(|h| h.len() > 128)
                || o.content_hash.as_ref().is_some_and(|h| h.len() > 128)
        })
        || page.next_cursor.as_ref().is_some_and(|s| s.len() > 4096)
    {
        return Err(Error::ResourceExhausted(
            "catalog response exceeds bounds".into(),
        ));
    }
    Ok(())
}
// Exact inclusive upper bound for UTF-8 keys <=4096 bytes starting with this prefix.
// Advancing past it skips even a huge folder without scanning its children or skipping its sibling.
fn prefix_upper_bound(prefix: &str) -> String {
    let mut bound = prefix.to_owned();
    while bound.len() + 4 <= 4096 {
        bound.push('\u{10ffff}');
    }
    match 4096 - bound.len() {
        3 => bound.push('\u{ffff}'),
        2 => bound.push('\u{7ff}'),
        1 => bound.push('\u{7f}'),
        _ => {}
    }
    bound
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    struct Rows {
        rows: Vec<String>,
        calls: Mutex<Vec<Option<String>>>,
    }
    impl Catalog for Rows {
        fn buckets(&self) -> Vec<String> {
            vec!["data".into()]
        }
        fn list(&self, _: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page> {
            self.calls.lock().push(after.map(str::to_owned));
            let mut keys: Vec<_> = self
                .rows
                .iter()
                .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
                .take(limit + 1)
                .cloned()
                .collect();
            let next_cursor = if keys.len() > limit {
                keys.pop();
                keys.last().cloned()
            } else {
                None
            };
            Ok(Page {
                objects: keys
                    .into_iter()
                    .map(|key| Entry {
                        key,
                        size: 1,
                        modified_unix_seconds: None,
                        version: None,
                        content_hash: None,
                    })
                    .collect(),
                next_cursor,
            })
        }
    }
    fn access() -> Access {
        let tables = contracts::table::PlatformTableClient::from_unified(std::sync::Arc::new(
            contracts::test_support::MemTable::new(),
        ));
        let authz_store =
            std::sync::Arc::new(auth::authz::AuthzStore::new(tables, Default::default()).unwrap());
        let actor = auth::authz::ActorAuthority::root();
        authz_store
            .upsert_namespace(
                &actor,
                auth::authz::UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        authz_store
            .upsert_role(
                &actor,
                auth::authz::UpsertRoleInput {
                    namespace: "root".into(),
                    name: "reader".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/hidden/*"}]}"#.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        let authorizer = std::sync::Arc::new(auth::authz::Authorizer::new(
            authz_store,
            std::sync::Arc::new(contracts::QuarantineSet::new()),
            std::sync::Arc::new(auth::authz::DenialEmitter::new(
                std::time::Duration::from_secs(60),
                None,
            )),
            0,
            64 * 1024,
        ));
        let principal = contracts::authz::Principal::authenticated(
            contracts::authz::AuthenticatedPrincipalSpec {
                kind: contracts::authz::PrincipalKind::RoleSession,
                arn: "arn:gamja:iam::root:role/reader".into(),
                namespace: "root".into(),
                userid: "reader".into(),
                role_name: Some("reader".into()),
                role_session_name: Some("reader".into()),
                source_identity: None,
                issuer: Some("https://idp".into()),
                sub: Some("reader".into()),
                aud: Vec::new(),
                tags: std::collections::BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                claims: std::collections::BTreeMap::new(),
                auth_method: contracts::authz::AuthMethod::OidcCookie,
                expires_at: None,
                revocation_epoch: None,
                scim_active: true,
                access_key_id: None,
                service_account_id: None,
                peer_node_id: None,
            },
        )
        .unwrap();
        Access {
            is_admin: false,
            principal: "reader".into(),
            upload_owner: "reader".into(),
            role: Some("arn:gamja:iam::root:role/reader".into()),
            authz_principal: Some(principal),
            authorizer,
            registry_only: false,
            revision: None,
        }
    }
    #[test]
    fn folder_seek_bounds_filtering_and_denied_scan_budget() {
        for prefix in ["docs/", "한글/", &format!("{}/", "a".repeat(4094))] {
            let bound = prefix_upper_bound(prefix);
            assert_eq!(bound.len(), 4096);
            for suffix in ["", "file", "é", "\u{10ffff}"] {
                if prefix.len() + suffix.len() <= 4096 {
                    assert!(format!("{prefix}{suffix}") <= bound);
                }
            }
            let sibling = format!("{}0", prefix.trim_end_matches('/'));
            assert!(bound < sibling);
        }

        let mut rows = vec!["hidden/secret".into(), "z.txt".into()];
        rows.extend((0..1000).map(|i| format!("docs/{i:04}.txt")));
        rows.sort();
        let catalog = Rows {
            rows,
            calls: Mutex::new(Vec::new()),
        };
        let access = access();
        let first = list(&catalog, &access, "data", "", None, 1, true).unwrap();
        assert_eq!(first.prefixes, vec!["docs/"]);
        assert!(first.objects.is_empty());
        let next = list(
            &catalog,
            &access,
            "data",
            "",
            first.next_cursor.as_deref(),
            1,
            true,
        )
        .unwrap();
        assert!(next.prefixes.is_empty());
        assert_eq!(next.objects[0].key, "z.txt");
        assert!(next.next_cursor.is_none());
        assert_eq!(catalog.calls.lock().len(), 2);
        let inside = list(&catalog, &access, "data", "docs/", None, 20, true).unwrap();
        assert_eq!(inside.objects.len(), 20);
        assert!(inside.prefixes.is_empty());

        let denied_only = Rows {
            rows: (0..1000).map(|i| format!("hidden/{i:04}")).collect(),
            calls: Mutex::new(Vec::new()),
        };
        let page = list(&denied_only, &access, "data", "", None, 20, true).unwrap();
        assert!(page.objects.is_empty() && page.prefixes.is_empty());
        assert!(page.next_cursor.is_some());
        assert_eq!(denied_only.calls.lock().len(), 4);
    }
}
