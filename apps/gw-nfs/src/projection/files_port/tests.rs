use super::*;
use contracts::unified_view::{
    CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInodeKind,
    ProjectionActor, ProjectionMode, ProjectionRbacScope, ProjectionSource,
};
use model::Error;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

struct PagedSpyProjectionPort {
    entries: BTreeMap<String, ProjectedInode>,
    full_readdir_calls: AtomicUsize,
    page_calls: AtomicUsize,
}

impl PagedSpyProjectionPort {
    fn with_names(names: &[&str]) -> Self {
        let mut entries = BTreeMap::new();
        for (idx, name) in names.iter().enumerate() {
            let inode = 100 + (names.len() - idx) as u64;
            entries.insert(
                (*name).to_owned(),
                ProjectedInode {
                    inode,
                    parent_inode: ROOT_INODE,
                    name: (*name).to_owned(),
                    full_path: format!("/{name}"),
                    kind: ProjectedInodeKind::File,
                    size_bytes: 0,
                    mode: 0o444,
                    mtime_secs: 1,
                    spans: Vec::new(),
                },
            );
        }
        Self {
            entries,
            full_readdir_calls: AtomicUsize::new(0),
            page_calls: AtomicUsize::new(0),
        }
    }
}

impl ProjectionPort for PagedSpyProjectionPort {
    fn create_projection(&self, _req: &CreateProjectionReq) -> model::Result<ProjectionRef> {
        Err(Error::InvalidArgument("unused"))
    }

    fn get_projection(&self, id: &ProjectionId) -> model::Result<ProjectionRef> {
        Ok(ProjectionRef {
            projection_id: id.clone(),
            export_path: "/proj/test".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: "".into(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "alice".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            file_count: self.entries.len() as u64,
            dir_count: 1,
            total_bytes: 0,
            copied_bytes: 0,
            created_at_ms: 0,
        })
    }

    fn list_projections(&self) -> model::Result<Vec<ProjectionRef>> {
        Ok(Vec::new())
    }

    fn delete_projection(&self, _req: &DeleteProjectionReq) -> model::Result<()> {
        Ok(())
    }

    fn getattr(
        &self,
        _id: &ProjectionId,
        inode: u64,
        _p: &str,
        _r: &[String],
    ) -> model::Result<ProjectedInode> {
        if inode == ROOT_INODE {
            return Ok(ProjectedInode {
                inode: ROOT_INODE,
                parent_inode: ROOT_INODE,
                name: "/".into(),
                full_path: "/".into(),
                kind: ProjectedInodeKind::Directory,
                size_bytes: 0,
                mode: 0o555,
                mtime_secs: 1,
                spans: Vec::new(),
            });
        }
        self.entries
            .values()
            .find(|n| n.inode == inode)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn lookup(
        &self,
        _id: &ProjectionId,
        parent: u64,
        name: &str,
        _p: &str,
        _r: &[String],
    ) -> model::Result<ProjectedInode> {
        if parent != ROOT_INODE {
            return Err(Error::NotFound);
        }
        self.entries.get(name).cloned().ok_or(Error::NotFound)
    }

    fn readdir(
        &self,
        _id: &ProjectionId,
        _dir: u64,
        _p: &str,
        _r: &[String],
    ) -> model::Result<Vec<ProjectedInode>> {
        self.full_readdir_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.entries.values().cloned().collect())
    }

    fn readdir_page(
        &self,
        _id: &ProjectionId,
        dir: u64,
        after: Option<&str>,
        limit: usize,
        _p: &str,
        _r: &[String],
    ) -> model::Result<ProjectedDirPage> {
        if limit == 0 {
            return Err(Error::InvalidArgument("limit must be positive"));
        }
        if dir != ROOT_INODE {
            return Err(Error::NotFound);
        }
        self.page_calls.fetch_add(1, Ordering::Relaxed);
        let mut filtered: Vec<ProjectedInode> = self
            .entries
            .iter()
            .filter(|(k, _)| after.is_none_or(|cursor| k.as_str() > cursor))
            .take(limit + 1)
            .map(|(_, v)| v.clone())
            .collect();
        let eof = filtered.len() <= limit;
        filtered.truncate(limit);
        Ok(ProjectedDirPage {
            entries: filtered,
            eof,
        })
    }

    fn read_range(
        &self,
        _id: &ProjectionId,
        _inode: u64,
        _offset: u64,
        _length: u64,
        _actor: ProjectionActor<'_>,
        _out: &mut dyn Write,
    ) -> model::Result<u64> {
        Ok(0)
    }

    fn write_overlay(
        &self,
        _id: &ProjectionId,
        _inode: u64,
        _offset: u64,
        _data: &[u8],
        _actor: ProjectionActor<'_>,
    ) -> model::Result<u64> {
        Err(Error::Unauthorized)
    }

    fn create_overlay_file(
        &self,
        _id: &ProjectionId,
        _parent: u64,
        _name: &str,
        _mode: u32,
        _p: &str,
        _r: &[String],
    ) -> model::Result<ProjectedInode> {
        Err(Error::Unauthorized)
    }

    fn mkdir_overlay(
        &self,
        _id: &ProjectionId,
        _parent: u64,
        _name: &str,
        _mode: u32,
        _p: &str,
        _r: &[String],
    ) -> model::Result<ProjectedInode> {
        Err(Error::Unauthorized)
    }

    fn unlink_overlay(
        &self,
        _id: &ProjectionId,
        _parent: u64,
        _name: &str,
        _p: &str,
        _r: &[String],
    ) -> model::Result<()> {
        Err(Error::Unauthorized)
    }

    fn rename_overlay(
        &self,
        _id: &ProjectionId,
        _src_parent: u64,
        _src_name: &str,
        _dst_parent: u64,
        _dst_name: &str,
        _actor: ProjectionActor<'_>,
    ) -> model::Result<()> {
        Err(Error::Unauthorized)
    }
}

fn make_files_port(names: &[&str]) -> (Arc<PagedSpyProjectionPort>, ProjectionFilesPort) {
    let spy = Arc::new(PagedSpyProjectionPort::with_names(names));
    let port = ProjectionFilesPort::new(
        spy.clone(),
        ProjectionId::parse("spy-proj").unwrap(),
        "alice".into(),
        Vec::new(),
        Arc::new(QuarantineSet::default()),
    );
    (spy, port)
}

#[test]
fn files_port_readdir_and_readdir_names_use_cursor_paging() {
    let (empty_spy, empty_port) = make_files_port(&[]);
    let empty = empty_port.readdir(ROOT_INODE, 0, 4).unwrap();
    assert!(empty.entries.is_empty());
    assert!(empty.eof);
    assert_eq!(empty_spy.full_readdir_calls.load(Ordering::Relaxed), 0);

    let names = ["a", "b", "c", "d", "e", "f", "g"];
    let (spy, files) = make_files_port(&names);

    // Multi-page readdir via cookie cursor: exact page_size=3 -> [3, 3, 1].
    let p1 = files.readdir(ROOT_INODE, 0, 3).unwrap();
    assert!(!p1.eof);
    assert_eq!(
        p1.entries
            .iter()
            .map(|e| (e.cookie, e.name.as_str()))
            .collect::<Vec<_>>(),
        vec![(1, "a"), (2, "b"), (3, "c")]
    );

    // Mid-page resume (simulating NFS maxcount truncation at cookie 2).
    let resumed = files.readdir(ROOT_INODE, 2, 3).unwrap();
    assert!(!resumed.eof);
    assert_eq!(
        resumed
            .entries
            .iter()
            .map(|e| (e.cookie, e.name.as_str()))
            .collect::<Vec<_>>(),
        vec![(3, "c"), (4, "d"), (5, "e")]
    );

    let p3 = files.readdir(ROOT_INODE, 5, 2).unwrap();
    assert!(p3.eof);
    assert_eq!(
        p3.entries
            .iter()
            .map(|e| (e.cookie, e.name.as_str()))
            .collect::<Vec<_>>(),
        vec![(6, "f"), (7, "g")]
    );
    assert_eq!(spy.full_readdir_calls.load(Ordering::Relaxed), 0);
    assert_eq!(spy.page_calls.load(Ordering::Relaxed), 3);

    // Cold cache miss ordinal fallback returns entries after ordinal 4 cleanly.
    files.cursor_cache.lock().unwrap().by_cookie.clear();
    let cold = files.readdir(ROOT_INODE, 4, 3).unwrap();
    assert!(cold.eof);
    assert_eq!(
        cold.entries
            .iter()
            .map(|e| (e.cookie, e.name.as_str()))
            .collect::<Vec<_>>(),
        vec![(5, "e"), (6, "f"), (7, "g")]
    );

    // readdir_names also uses readdir_page without calling full readdir.
    let n1 = files.readdir_names(ROOT_INODE, Some("c"), 2).unwrap();
    assert!(!n1.eof);
    assert_eq!(
        n1.entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["d", "e"]
    );
    let n2 = files.readdir_names(ROOT_INODE, Some("e"), 2).unwrap();
    assert!(n2.eof);
    assert_eq!(
        n2.entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["f", "g"]
    );
    assert_eq!(spy.full_readdir_calls.load(Ordering::Relaxed), 0);
}
