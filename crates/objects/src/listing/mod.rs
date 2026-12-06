use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::vec::IntoIter;

use contracts::files::{DirEntry, DirPage, FileAttributes, FileKind, MAX_DIR_PAGE_LIMIT};
use contracts::{BlobPort, MAX_OBJECT_BATCH, NamespacePort, ObjectService};
use filesystem::FileSystem;
use model::{Error, ObjectPage, Result};

use crate::{FileObjects, object_error};

mod native;

const MAX_KEY_BYTES: usize = contracts::validation::MAX_OBJECT_KEY_BYTES;

struct Frame {
    inode: u64,
    cookie: u64,
    path_len: usize,
    buffered: IntoIter<DirEntry>,
    eof: bool,
}

impl Frame {
    fn new(inode: u64, path_len: usize) -> Self {
        Self {
            inode,
            cookie: 0,
            path_len,
            buffered: Vec::new().into_iter(),
            eof: false,
        }
    }

    fn next_entry<T: DirectoryTree>(&mut self, tree: &T) -> Result<Option<DirEntry>> {
        if let Some(entry) = self.buffered.next() {
            return Ok(Some(entry));
        }
        if self.eof {
            return Ok(None);
        }
        let page = tree.readdir_plus(self.inode, self.cookie, MAX_DIR_PAGE_LIMIT)?;
        self.eof = page.eof;
        self.buffered = page.entries.into_iter();
        Ok(self.buffered.next())
    }
}

trait DirectoryTree {
    fn root(&self) -> u64;
    fn readdir_plus(&self, inode: u64, cookie: u64, limit: usize) -> Result<DirPage>;
    fn getattr(&self, inode: u64) -> Result<Option<FileAttributes>>;
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static> DirectoryTree
    for FileSystem<M, B>
{
    fn root(&self) -> u64 {
        FileSystem::root(self)
    }

    fn readdir_plus(&self, inode: u64, cookie: u64, limit: usize) -> Result<DirPage> {
        FileSystem::readdir_plus(self, inode, cookie, limit).map_err(object_error)
    }

    fn getattr(&self, inode: u64) -> Result<Option<FileAttributes>> {
        match FileSystem::getattr(self, inode) {
            Ok(attributes) => Ok(Some(attributes)),
            Err(filesystem::model::Error::NotFound | filesystem::model::Error::Stale) => Ok(None),
            Err(error) => Err(object_error(error)),
        }
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static>
    FileObjects<M, B>
{
    pub(crate) fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        if limit == 0
            || limit > MAX_OBJECT_BATCH
            || prefix.len() > MAX_KEY_BYTES
            || prefix.contains('\0')
            || after.is_some_and(|after| after.len() > MAX_KEY_BYTES)
        {
            return Err(Error::InvalidArgument(
                "invalid shared object list bounds".into(),
            ));
        }
        if let Some(page) = self.list_native(prefix, after, limit)? {
            return Ok(page);
        }
        let (candidates, more) =
            collect_fallback_candidates(self.filesystem.as_ref(), prefix, after, limit)?;
        let mut objects = Vec::with_capacity(candidates.len());
        for key in candidates {
            match self.head_object(self.dataset, &key) {
                Ok(object) => objects.push(object),
                Err(Error::NotFound | Error::Conflict(_)) => {
                    return Err(Error::Conflict(
                        "namespace changed while listing objects".into(),
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        let next_cursor = if more {
            objects.last().map(|object| object.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
}

fn collect_fallback_candidates<T: DirectoryTree>(
    tree: &T,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(BTreeSet<String>, bool)> {
    if after.is_some_and(|a| a > prefix && !a.starts_with(prefix)) {
        return Ok((BTreeSet::new(), false));
    }
    // Baseline: stream the tree in batched `readdir_plus` pages and keep only the
    // smallest requested candidates. A plain directory DFS is not key-sorted:
    // `a-` must precede directory `a/x`.
    let candidate_limit = limit + 1;
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    let mut path = String::new();
    let mut stack = vec![Frame::new(tree.root(), 0)];
    while let Some(frame) = stack.last_mut() {
        path.truncate(frame.path_len);
        let Some(entry) = frame.next_entry(tree)? else {
            stack.pop();
            continue;
        };
        if entry.cookie <= frame.cookie {
            return Err(Error::Corruption(
                "non-progressing filesystem directory cookie"
                    .to_owned()
                    .into(),
            ));
        }
        frame.cookie = entry.cookie;
        let sep_len = usize::from(frame.path_len > 0);
        if frame.path_len + sep_len + entry.name.len() > MAX_KEY_BYTES {
            continue;
        }
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(&entry.name);
        let upper = (candidates.len() >= candidate_limit)
            .then(|| candidates.last().map(String::as_str))
            .flatten();
        let maybe_file = file_could_match(&path, prefix, after, upper);
        let maybe_dir = dir_could_match(&path, prefix, after, upper);
        if !maybe_file && !maybe_dir {
            continue;
        }
        let attributes = match entry.attrs {
            Some(attributes) => attributes,
            None => match tree.getattr(entry.inode)? {
                Some(attributes) => attributes,
                None => continue,
            },
        };
        match attributes.kind {
            FileKind::Directory if maybe_dir => {
                stack.push(Frame::new(entry.inode, path.len()));
            }
            FileKind::File if maybe_file => {
                candidates.insert(path.clone());
                if candidates.len() > candidate_limit {
                    candidates.pop_last();
                }
            }
            _ => {}
        }
    }
    let more = candidates.len() > limit;
    if more {
        candidates.pop_last();
    }
    Ok((candidates, more))
}

fn file_could_match(path: &str, prefix: &str, after: Option<&str>, upper: Option<&str>) -> bool {
    path.starts_with(prefix) && after.is_none_or(|a| path > a) && upper.is_none_or(|u| path < u)
}

fn dir_could_match(path: &str, prefix: &str, after: Option<&str>, upper: Option<&str>) -> bool {
    path.len() + 1 < MAX_KEY_BYTES
        && dir_matches_prefix(path, prefix)
        && after.is_none_or(|a| dir_after_ok(path, a))
        && upper.is_none_or(|u| cmp_dir_prefix(path, u).is_lt())
}

fn dir_matches_prefix(path: &str, prefix: &str) -> bool {
    path.starts_with(prefix)
        || prefix
            .strip_prefix(path)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

/// Returns `true` if a descendant `"{path}/..."` can be strictly greater than `after`.
fn dir_after_ok(path: &str, after: &str) -> bool {
    let p = path.as_bytes();
    let a = after.as_bytes();
    let shared = p.len().min(a.len());
    match p[..shared].cmp(&a[..shared]) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => a.len() <= p.len() || a[p.len()] <= b'/',
    }
}

/// Compares `"{path}/"` lexicographically against `other` without allocating.
fn cmp_dir_prefix(path: &str, other: &str) -> Ordering {
    let p = path.as_bytes();
    let o = other.as_bytes();
    let shared = p.len().min(o.len());
    match p[..shared].cmp(&o[..shared]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    if o.len() <= p.len() {
        Ordering::Greater
    } else {
        match b'/'.cmp(&o[p.len()]) {
            Ordering::Equal => {
                if o.len() == p.len() + 1 {
                    Ordering::Equal
                } else {
                    Ordering::Less
                }
            }
            ord => ord,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::{FileTime, ROOT_INODE};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    struct MockNode {
        attrs: Option<FileAttributes>,
        entries: Vec<(u64, String, u64)>,
    }

    struct CountingMockTree {
        nodes: HashMap<u64, MockNode>,
        next_inode: u64,
        populate_attrs: bool,
        page_cap: usize,
        readdir_plus_calls: AtomicUsize,
        getattr_calls: AtomicUsize,
        last_readdir_limit: AtomicUsize,
    }

    impl CountingMockTree {
        fn new(populate_attrs: bool, page_cap: usize) -> Self {
            let mut nodes = HashMap::new();
            nodes.insert(
                ROOT_INODE,
                MockNode {
                    attrs: Some(mock_attrs(ROOT_INODE, FileKind::Directory)),
                    entries: Vec::new(),
                },
            );
            Self {
                nodes,
                next_inode: ROOT_INODE + 1,
                populate_attrs,
                page_cap,
                readdir_plus_calls: AtomicUsize::new(0),
                getattr_calls: AtomicUsize::new(0),
                last_readdir_limit: AtomicUsize::new(0),
            }
        }

        fn alloc_node(&mut self, kind: FileKind) -> u64 {
            let inode = self.next_inode;
            self.next_inode += 1;
            self.nodes.insert(
                inode,
                MockNode {
                    attrs: Some(mock_attrs(inode, kind)),
                    entries: Vec::new(),
                },
            );
            inode
        }

        fn ensure_dir(&mut self, path: &str) -> u64 {
            let mut parent = ROOT_INODE;
            for seg in path.split('/').filter(|s| !s.is_empty()) {
                let existing = self.nodes[&parent]
                    .entries
                    .iter()
                    .find(|(_, name, _)| name == seg)
                    .map(|(_, _, inode)| *inode);
                parent = match existing {
                    Some(inode) => {
                        assert_eq!(
                            self.nodes[&inode].attrs.as_ref().map(|a| a.kind),
                            Some(FileKind::Directory),
                            "mock path collision: {seg:?} is not a directory"
                        );
                        inode
                    }
                    None => {
                        let inode = self.alloc_node(FileKind::Directory);
                        let parent_node = self.nodes.get_mut(&parent).expect("parent exists");
                        let cookie = (parent_node.entries.len() as u64) + 1;
                        parent_node.entries.push((cookie, seg.to_owned(), inode));
                        inode
                    }
                };
            }
            parent
        }

        fn add_entry(&mut self, key: &str, kind: FileKind) -> u64 {
            let (parent_path, name) = match key.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", key),
            };
            let parent = self.ensure_dir(parent_path);
            let inode = self.alloc_node(kind);
            let parent_node = self.nodes.get_mut(&parent).expect("parent exists");
            let cookie = (parent_node.entries.len() as u64) + 1;
            parent_node.entries.push((cookie, name.to_owned(), inode));
            inode
        }

        fn add_file(&mut self, key: &str) -> u64 {
            self.add_entry(key, FileKind::File)
        }

        fn mark_stale(&mut self, inode: u64) {
            if let Some(node) = self.nodes.get_mut(&inode) {
                node.attrs = None;
            }
        }

        fn reverse_directory_order(&mut self) {
            for node in self.nodes.values_mut() {
                node.entries.reverse();
                for (idx, entry) in node.entries.iter_mut().enumerate() {
                    entry.0 = (idx as u64) + 1;
                }
            }
        }

        fn reset_counts(&self) {
            self.readdir_plus_calls.store(0, AtomicOrdering::SeqCst);
            self.getattr_calls.store(0, AtomicOrdering::SeqCst);
            self.last_readdir_limit.store(0, AtomicOrdering::SeqCst);
        }

        fn readdir_calls(&self) -> usize {
            self.readdir_plus_calls.load(AtomicOrdering::SeqCst)
        }

        fn getattr_calls(&self) -> usize {
            self.getattr_calls.load(AtomicOrdering::SeqCst)
        }
    }

    impl DirectoryTree for CountingMockTree {
        fn root(&self) -> u64 {
            ROOT_INODE
        }

        fn readdir_plus(&self, inode: u64, cookie: u64, limit: usize) -> Result<DirPage> {
            self.readdir_plus_calls.fetch_add(1, AtomicOrdering::SeqCst);
            self.last_readdir_limit.store(limit, AtomicOrdering::SeqCst);
            let effective_limit = limit.min(self.page_cap);
            let node = self.nodes.get(&inode).ok_or(Error::NotFound)?;
            let mut matching = node
                .entries
                .iter()
                .filter(|(c, _, _)| *c > cookie)
                .peekable();
            let mut entries = Vec::with_capacity(effective_limit);
            while entries.len() < effective_limit {
                let Some((entry_cookie, name, child_inode)) = matching.next() else {
                    break;
                };
                let attrs = if self.populate_attrs {
                    self.nodes.get(child_inode).and_then(|n| n.attrs.clone())
                } else {
                    None
                };
                entries.push(DirEntry {
                    cookie: *entry_cookie,
                    name: name.clone(),
                    inode: *child_inode,
                    attrs,
                });
            }
            let eof = matching.peek().is_none();
            Ok(DirPage { entries, eof })
        }

        fn getattr(&self, inode: u64) -> Result<Option<FileAttributes>> {
            self.getattr_calls.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(self.nodes.get(&inode).and_then(|n| n.attrs.clone()))
        }
    }

    fn mock_attrs(inode: u64, kind: FileKind) -> FileAttributes {
        FileAttributes {
            inode,
            generation: 1,
            kind,
            size: 16,
            mode: if kind == FileKind::Directory {
                0o755
            } else {
                0o644
            },
            uid: 0,
            gid: 0,
            nlink: 1,
            change: 1,
            atime: FileTime::default(),
            mtime: FileTime::default(),
            ctime: FileTime::default(),
            exclusive_verifier: None,
        }
    }

    fn oracle_page(
        all_files: &[&str],
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> (Vec<String>, Option<String>) {
        let mut matched: Vec<String> = all_files
            .iter()
            .copied()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| *k > a))
            .map(str::to_owned)
            .collect();
        matched.sort();
        matched.dedup();
        let more = matched.len() > limit;
        matched.truncate(limit);
        let next_cursor = more.then(|| matched.last().cloned()).flatten();
        (matched, next_cursor)
    }

    #[test]
    fn fallback_matches_lexicographical_oracle_across_prefixes_delimiters_and_cursors() {
        let files = [
            "a-",
            "a--/q",
            "a.",
            "a../z",
            "a/0",
            "a/a",
            "a/b/c",
            "a/b/d",
            "a/z",
            "a0",
            "a00/x",
            "b",
            "b0/1",
            "c/deep/1/2/3",
        ];
        for populate_attrs in [true, false] {
            for page_cap in [MAX_DIR_PAGE_LIMIT, 2] {
                let mut tree = CountingMockTree::new(populate_attrs, page_cap);
                for key in files {
                    tree.add_file(key);
                }
                tree.ensure_dir("empty");
                tree.add_entry("a/sym", FileKind::Symlink);
                // Scramble directory cookie order so tests prove sorting is independent of FS order.
                tree.reverse_directory_order();

                let prefixes = [
                    "", "a", "a-", "a/", "a/b", "a/b/", "a0", "a//", "b/", "c/", "empty/", "z",
                ];
                for prefix in prefixes {
                    for limit in [1usize, 2, 3, 7, MAX_DIR_PAGE_LIMIT] {
                        let mut cursor: Option<String> = None;
                        loop {
                            let (got_set, got_more) = collect_fallback_candidates(
                                &tree,
                                prefix,
                                cursor.as_deref(),
                                limit,
                            )
                            .expect("fallback list must succeed");
                            let got: Vec<String> = got_set.into_iter().collect();
                            let got_next = got_more.then(|| got.last().cloned()).flatten();
                            let (exp, exp_next) =
                                oracle_page(&files, prefix, cursor.as_deref(), limit);
                            assert_eq!(
                                (got, got_next.clone()),
                                (exp, exp_next),
                                "mismatch for populate_attrs={populate_attrs}, page_cap={page_cap}, prefix={prefix:?}, cursor={cursor:?}, limit={limit}"
                            );
                            cursor = got_next;
                            if cursor.is_none() {
                                break;
                            }
                        }
                    }
                }

                // Explicit delimiter-boundary and past-prefix `after` checks.
                for (prefix, after) in [
                    ("a/", Some("a")),
                    ("a/", Some("a-")),
                    ("a/", Some("a/")),
                    ("a/", Some("a/a")),
                    ("a/", Some("a0")),
                    ("a/", Some("b")),
                    ("", Some("a-")),
                    ("", Some("a/")),
                    ("", Some("a0")),
                ] {
                    let (got_set, got_more) =
                        collect_fallback_candidates(&tree, prefix, after, 4).unwrap();
                    let got: Vec<String> = got_set.into_iter().collect();
                    let got_next = got_more.then(|| got.last().cloned()).flatten();
                    let (exp, exp_next) = oracle_page(&files, prefix, after, 4);
                    assert_eq!((got, got_next), (exp, exp_next));
                }
            }
        }
    }

    #[test]
    fn batched_readdir_plus_drastically_reduces_readdir_and_getattr_calls() {
        let mut tree = CountingMockTree::new(true, MAX_DIR_PAGE_LIMIT);
        let mut expected_bucket = Vec::new();
        for i in 0..300usize {
            let key = format!("bucket/file-{i:03}");
            tree.add_file(&key);
            expected_bucket.push(key);
            tree.add_file(&format!("other/file-{i:03}"));
        }
        for i in 0..50usize {
            tree.add_file(&format!("zzz-{i:02}/nested"));
        }

        // 1. With `attrs = Some(...)` from `readdir_plus`: zero `getattr` calls, 4 batched `readdir_plus` calls.
        tree.reset_counts();
        let (page, more) = collect_fallback_candidates(&tree, "bucket/", None, 50).unwrap();
        let keys: Vec<String> = page.into_iter().collect();
        assert_eq!(keys, expected_bucket[..50]);
        assert!(more);
        assert_eq!(
            tree.last_readdir_limit.load(AtomicOrdering::SeqCst),
            MAX_DIR_PAGE_LIMIT
        );
        assert_eq!(
            tree.getattr_calls(),
            0,
            "readdir_plus attrs must avoid getattr"
        );
        assert_eq!(
            tree.readdir_calls(),
            4,
            "expected 1 root batch + 3 bucket batches (300 / 128), skipping other/ and zzz-*"
        );

        // 2. With `attrs = None` fallback: early prefix + after pruning avoids `getattr` on non-matching entries.
        tree.populate_attrs = false;
        tree.reset_counts();
        let (page, more) =
            collect_fallback_candidates(&tree, "bucket/", Some("bucket/file-249"), 50).unwrap();
        let keys: Vec<String> = page.into_iter().collect();
        assert_eq!(keys, expected_bucket[250..300]);
        assert!(!more);
        assert_eq!(tree.readdir_calls(), 4);
        // 1 getattr for dir `"bucket"`, 1 for `"bucket/file-249"` (could be a dir with children > after),
        // and 50 for `"bucket/file-250"..="bucket/file-299"`. All 51 unrelated root dirs and 249 earlier
        // files (`file-000`..`file-248`) are pruned before `getattr`.
        assert_eq!(
            tree.getattr_calls(),
            52,
            "prefix/after pruning must skip getattr on 51 unrelated root dirs and 249 earlier files"
        );

        // 3. Upper-bound pruning: once top-(limit+1) candidates are full, higher siblings and subtrees
        // are pruned without descending or calling `getattr`.
        tree.reset_counts();
        let (page, more) = collect_fallback_candidates(&tree, "", None, 50).unwrap();
        let keys: Vec<String> = page.into_iter().collect();
        assert_eq!(keys, expected_bucket[..50]);
        assert!(more);
        assert_eq!(
            tree.readdir_calls(),
            4,
            "upper-bound pruning must skip descending into other/ and all 50 zzz-* dirs"
        );
        // 1 getattr for `"bucket"` + 51 for `"bucket/file-000"..="bucket/file-050"` (fills top-51).
        // All remaining 249 files in `bucket/` plus `other` and 50 `zzz-*` dirs are pruned by `upper`.
        assert_eq!(tree.getattr_calls(), 52);

        // 4. Past-prefix `after` returns empty immediately with zero filesystem calls.
        tree.reset_counts();
        let (empty, more) = collect_fallback_candidates(&tree, "bucket/", Some("c"), 10).unwrap();
        assert!(empty.is_empty() && !more);
        assert_eq!(tree.readdir_calls(), 0);
        assert_eq!(tree.getattr_calls(), 0);
    }

    #[test]
    fn stale_inodes_oversized_keys_and_non_progressing_cookies_are_handled() {
        let mut tree = CountingMockTree::new(false, MAX_DIR_PAGE_LIMIT);
        let stale_inode = tree.add_file("a/gone");
        tree.mark_stale(stale_inode);
        tree.add_file("a/kept");

        // Oversized key (> 4096 bytes) is skipped cleanly without error.
        let deep_dir = format!("{}/{}", "d".repeat(200), "e".repeat(200));
        let mut long_path = deep_dir.clone();
        for _ in 0..10 {
            long_path.push('/');
            long_path.push_str(&"x".repeat(400));
        }
        tree.add_file(&long_path);

        let (keys, more) = collect_fallback_candidates(&tree, "", None, 10).unwrap();
        assert_eq!(keys.into_iter().collect::<Vec<_>>(), vec!["a/kept"]);
        assert!(!more);

        // Non-progressing cookies (cookie == 0 on first entry, or duplicate cookie mid-batch)
        // fail closed with Corruption.
        struct BadCookieTree {
            entries: Vec<DirEntry>,
        }
        impl DirectoryTree for BadCookieTree {
            fn root(&self) -> u64 {
                ROOT_INODE
            }
            fn readdir_plus(&self, _inode: u64, _cookie: u64, _limit: usize) -> Result<DirPage> {
                Ok(DirPage {
                    entries: self.entries.clone(),
                    eof: true,
                })
            }
            fn getattr(&self, _inode: u64) -> Result<Option<FileAttributes>> {
                Ok(None)
            }
        }
        for bad_entries in [
            vec![DirEntry {
                cookie: 0,
                name: "bad".into(),
                inode: 2,
                attrs: Some(mock_attrs(2, FileKind::File)),
            }],
            vec![
                DirEntry {
                    cookie: 5,
                    name: "first".into(),
                    inode: 2,
                    attrs: Some(mock_attrs(2, FileKind::File)),
                },
                DirEntry {
                    cookie: 5,
                    name: "dup-cookie".into(),
                    inode: 3,
                    attrs: Some(mock_attrs(3, FileKind::File)),
                },
            ],
        ] {
            let err = collect_fallback_candidates(
                &BadCookieTree {
                    entries: bad_entries,
                },
                "",
                None,
                10,
            )
            .unwrap_err();
            assert!(matches!(err, Error::Corruption(_)), "got {err:?}");
        }
    }

    #[test]
    fn dir_prefix_comparison_helpers_match_allocating_oracle() {
        let samples = [
            "", "a", "a-", "a--", "a.", "a/", "a/a", "a/z", "a0", "ab", "b", "b/c",
        ];
        for path in samples.iter().copied().filter(|s| !s.is_empty()) {
            let dir_slash = format!("{path}/");
            for other in samples {
                let expected_after =
                    other < dir_slash.as_str() || other.starts_with(dir_slash.as_str());
                assert_eq!(
                    dir_after_ok(path, other),
                    expected_after,
                    "dir_after_ok({path:?}, {other:?})"
                );
                assert_eq!(
                    cmp_dir_prefix(path, other),
                    dir_slash.as_str().cmp(other),
                    "cmp_dir_prefix({path:?}, {other:?})"
                );
            }
        }
    }
}
