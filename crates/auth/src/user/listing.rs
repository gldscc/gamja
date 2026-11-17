//! Bounded, permission-filtered prefix pages. No data-sized folder set or cursor history.
use super::{Access, Catalog, Entry, Page};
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
        if page.objects.is_empty() {
            if page.next_cursor.is_some() {
                return Err(Error::Corruption("catalog cursor without rows".into()));
            }
            return Ok(result);
        }
        let last_key = page.objects.last().unwrap().key.clone();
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
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };
    struct Rows {
        rows: Vec<String>,
        calls: Mutex<Vec<Option<String>>>,
    }
    impl Catalog for Rows {
        fn buckets(&self) -> Vec<String> {
            vec!["data".into()]
        }
        fn list(&self, _: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page> {
            self.calls.lock().unwrap().push(after.map(str::to_owned));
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
        let policy=Arc::new(crate::rbac::Policy::new(crate::rbac::Settings{scopes:vec!["groups".into()],default_role:Some("role:reader".into()),policy_csv:"p, role:reader, objects, get, data/*, allow\np, role:reader, objects, get, data/hidden/*, deny".into()}).unwrap());
        let rbac = policy.bind(&crate::identity::Identity {
            issuer: "https://idp".into(),
            subject: "reader".into(),
            groups: vec![],
            roles: vec![],
            claims: BTreeMap::new(),
        });
        Access {
            is_admin: false,
            principal: "reader".into(),
            upload_owner: "reader".into(),
            role: None,
            policy: None,
            revision: None,
            rbac: Some(rbac),
        }
    }
    #[test]
    fn folder_seek_is_exact_at_unicode_and_maximum_key_boundaries() {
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
    }
    #[test]
    fn folders_do_not_repeat_and_denied_names_do_not_leak_across_pages() {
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
        assert_eq!(catalog.calls.lock().unwrap().len(), 2);
        let inside = list(&catalog, &access, "data", "docs/", None, 20, true).unwrap();
        assert_eq!(inside.objects.len(), 20);
        assert!(inside.prefixes.is_empty());
    }
    #[test]
    fn denied_scans_have_a_fixed_budget_and_a_progressing_cursor() {
        let catalog = Rows {
            rows: (0..1000).map(|i| format!("hidden/{i:04}")).collect(),
            calls: Mutex::new(Vec::new()),
        };
        let page = list(&catalog, &access(), "data", "", None, 20, true).unwrap();
        assert!(page.objects.is_empty() && page.prefixes.is_empty());
        assert!(page.next_cursor.is_some());
        assert_eq!(catalog.calls.lock().unwrap().len(), 4);
    }
}
