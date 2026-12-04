mod collection;
mod file;
mod metadata;
mod properties;

use super::*;
use auth::user::storage::{Node, validate_path};
use dav_server::{davpath::DavPath, fs::*};
use futures_util::stream;
use metadata::{Entry, Metadata};
use request::Scope;

#[derive(Clone)]
pub(crate) struct Files(pub Arc<Scope>);

fn path(path: &DavPath) -> FsResult<String> {
    let p = std::str::from_utf8(path.as_bytes())
        .map_err(|_| FsError::Forbidden)?
        .trim_matches('/');
    if p.split('/').count() > 64 {
        return Err(FsError::PathTooLong);
    }
    validate_path(p).map_err(|_| FsError::Forbidden)?;
    Ok(p.into())
}

fn error(scope: &Scope, e: Error) -> FsError {
    match e {
        Error::NotFound => FsError::NotFound,
        Error::Unauthorized => FsError::Forbidden,
        Error::Conflict(_) => {
            if let Some(kind) = request::ConflictKind::of(&e) {
                scope.mark_conflict(kind);
            }
            FsError::Exists
        }
        Error::InvalidArgument(_) => FsError::Forbidden,
        Error::ResourceExhausted(_) => FsError::InsufficientStorage,
        _ => FsError::GeneralFailure,
    }
}

fn dir_resource_path(p: &str) -> String {
    if p.is_empty() {
        String::new()
    } else {
        format!("{p}/")
    }
}

struct DirStreamState {
    fs: Files,
    directory: String,
    after: Option<String>,
    version: Option<String>,
    pending: std::vec::IntoIter<Node>,
    eof: bool,
}

impl DirStreamState {
    fn new(fs: Files, directory: String) -> Self {
        Self {
            fs,
            directory,
            after: None,
            version: None,
            pending: Vec::new().into_iter(),
            eof: false,
        }
    }

    fn take_visible_entry(&mut self) -> Option<Box<dyn DavDirEntry>> {
        for node in self.pending.by_ref() {
            if node.kind == "symlink" || node.name.chars().any(char::is_control) {
                continue;
            }
            let child = if self.directory.is_empty() {
                node.name.clone()
            } else {
                format!("{}/{}", self.directory, node.name)
            };
            let is_dir = node.kind == "directory";
            let resource = if is_dir { format!("{child}/") } else { child };
            let action = if is_dir { "list" } else { "get" };
            if self.fs.0.allowed(&resource, action) {
                return Some(Box::new(Entry(node, self.fs.0.binding().id.clone())));
            }
        }
        None
    }

    async fn fetch_next_page(&mut self) -> FsResult<bool> {
        if self.eof {
            return Ok(false);
        }
        let scope = self.fs.0.clone();
        let files = scope.state().files.clone();
        let share = scope.share().to_owned();
        let directory = self.directory.clone();
        let cursor = self.after.clone();
        let lease = scope.binding().clone();
        let page = scope
            .state()
            .work(move || {
                let _lease = lease;
                files.list(&share, &directory, cursor.as_deref(), 64)
            })
            .await
            .map_err(|e| error(&self.fs.0, e))?;

        let changed = !self.fs.0.operation().is_delete()
            && self.version.as_ref().is_some_and(|v| v != &page.version);
        if changed {
            return Err(FsError::GeneralFailure);
        }
        self.version = Some(page.version);
        self.eof = page.next_cursor.is_none();
        self.after = page.next_cursor;
        self.pending = page.entries.into_iter();
        Ok(true)
    }

    async fn next_entry(mut self) -> FsResult<Option<(Box<dyn DavDirEntry>, Self)>> {
        loop {
            if let Some(entry) = self.take_visible_entry() {
                return Ok(Some((entry, self)));
            }
            if !self.fetch_next_page().await? {
                return Ok(None);
            }
        }
    }
}

struct RelocateJob {
    scope: Arc<Scope>,
    from: String,
    source_version: String,
    to: String,
    target_version: Option<String>,
    collection_epoch: Option<u64>,
    moving: bool,
}

fn execute_relocate(job: RelocateJob) -> Result<()> {
    let files = &job.scope.state().files;
    let share = job.scope.share();
    let cancel = job.scope.cancel_signal();

    if let Some(epoch) = job.collection_epoch {
        let collections = files.as_collection().ok_or(model::Error::InvalidArgument(
            "collection transactions unsupported".into(),
        ))?;
        return collections
            .move_collection(
                auth::user::storage::Collection {
                    share,
                    source: &job.from,
                    source_version: &job.source_version,
                    target: &job.to,
                    target_version: job.target_version.as_deref(),
                    epoch,
                    recursive: true,
                },
                cancel,
            )
            .map(|_| ());
    }
    if job.moving {
        return files
            .move_conditional(
                share,
                &job.from,
                &job.source_version,
                &job.to,
                job.target_version.as_deref(),
                cancel,
            )
            .map(|_| ());
    }
    files
        .copy_conditional(
            share,
            &job.from,
            &job.source_version,
            &job.to,
            job.target_version.as_deref(),
            cancel,
        )
        .map(|_| ())
}

impl Files {
    async fn stat_fresh(&self, path: String) -> FsResult<Node> {
        let files = self.0.state().files.clone();
        let share = self.0.share().to_owned();
        let lease = self.0.binding().clone();
        self.0
            .state()
            .work(move || {
                let _lease = lease;
                files.stat(&share, &path)
            })
            .await
            .map_err(|e| error(&self.0, e))
    }

    async fn node(&self, path: &str) -> FsResult<Node> {
        if path == self.0.source() {
            if let Some(n) = self.0.published_node() {
                return Ok(n);
            }
            if let Some(n) = self.0.source_node() {
                return Ok(n.clone());
            }
        }
        self.stat_fresh(path.to_owned()).await
    }

    fn require(&self, path: &str, action: &str) -> FsResult<()> {
        self.0.check(path, action).map_err(|e| error(&self.0, e))
    }

    async fn load_metadata(&self, p: String) -> FsResult<Box<dyn DavMetaData>> {
        let node = self.node(&p).await?;
        let object = if node.kind == "directory" {
            dir_resource_path(&p)
        } else {
            p.clone()
        };
        let permitted = ["get", "put", "delete", "mkdir"]
            .iter()
            .any(|action| self.0.allowed(&p, action))
            || self.0.allowed(&object, "list");
        if !permitted {
            return Err(FsError::Forbidden);
        }
        Ok(Box::new(Metadata(node, self.0.binding().id.clone())))
    }

    async fn open_dir_stream(&self, p: String) -> FsResult<FsStream<Box<dyn DavDirEntry>>> {
        if self.deferred_destination(&p) || self.0.is_collection_copy_done(&p) {
            return Ok(Box::pin(stream::empty()));
        }
        self.require(&dir_resource_path(&p), "list")?;
        let state = DirStreamState::new(self.clone(), p);
        Ok(Box::pin(stream::try_unfold(
            state,
            DirStreamState::next_entry,
        )))
    }

    async fn make_dir(&self, p: String) -> FsResult<()> {
        if p.is_empty() {
            return Err(FsError::Forbidden);
        }
        self.require(&p, "mkdir")?;
        if self
            .0
            .operation()
            .should_copy_collection(&p, self.0.source_node())
        {
            return self.copy_collection(p).await;
        }
        let scope = self.0.clone();
        let files = scope.state().files.clone();
        let share = scope.share().to_owned();
        self.0
            .state()
            .work(move || {
                let result = files.mkdir(&share, &p);
                drop(scope);
                result
            })
            .await
            .map_err(|e| error(&self.0, e))
    }

    async fn remove(&self, dav_path: &DavPath) -> FsResult<()> {
        let p = path(dav_path)?;
        self.require(&p, "delete")?;
        if self.deferred_destination(&p) {
            return Ok(());
        }
        if p.is_empty() {
            return Err(FsError::Forbidden);
        }
        let mut node = self.node(&p).await?;
        if node.kind == "directory" {
            node = self.stat_fresh(p.clone()).await?;
        }
        let scope = self.0.clone();
        let share = scope.share().to_owned();
        let files = scope.state().files.clone();
        self.0
            .state()
            .work(move || {
                let result = files.delete(&share, &p, &node.version);
                drop(scope);
                result
            })
            .await
            .map_err(|e| error(&self.0, e))
    }

    async fn relocate(&self, from: String, to: String, moving: bool) -> FsResult<()> {
        self.require(&from, if moving { "delete" } else { "get" })?;
        self.require(&to, "put")?;
        let node = self.node(&from).await?;
        let target_version = self.0.operation().target_version_for(&to);
        let collection_epoch = if moving && node.kind == "directory" {
            Some(
                self.0
                    .operation()
                    .collection_epoch()
                    .ok_or(FsError::GeneralFailure)?,
            )
        } else {
            None
        };
        let permit = self
            .0
            .state()
            .transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| FsError::InsufficientStorage)?;
        let job = RelocateJob {
            scope: self.0.clone(),
            from,
            source_version: node.version,
            to,
            target_version,
            collection_epoch,
            moving,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("dav-copy".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let _permit = permit;
                let _ = tx.send(execute_relocate(job));
            })
            .map_err(|_| FsError::GeneralFailure)?;
        rx.await
            .map_err(|_| FsError::GeneralFailure)?
            .map_err(|e| error(&self.0, e))
    }
}

impl DavFileSystem for Files {
    fn open<'a>(&'a self, p: &'a DavPath, o: OpenOptions) -> FsFuture<'a, Box<dyn DavFile>> {
        Box::pin(async move { file::open(self, path(p)?, o).await })
    }

    fn metadata<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        Box::pin(async move { self.load_metadata(path(p)?).await })
    }

    fn symlink_metadata<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        DavFileSystem::metadata(self, p)
    }

    fn read_dir<'a>(
        &'a self,
        p: &'a DavPath,
        _: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        Box::pin(async move { self.open_dir_stream(path(p)?).await })
    }

    fn create_dir<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move { self.make_dir(path(p)?).await })
    }

    fn remove_file<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(self.remove(p))
    }

    fn remove_dir<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(self.remove(p))
    }

    fn copy<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move { self.relocate(path(from)?, path(to)?, false).await })
    }

    fn rename<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move { self.relocate(path(from)?, path(to)?, true).await })
    }

    fn have_props<'a>(
        &'a self,
        _p: &'a DavPath,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }

    fn patch_props<'a>(
        &'a self,
        p: &'a DavPath,
        patch: Vec<(bool, DavProp)>,
    ) -> FsFuture<'a, Vec<(http::StatusCode, DavProp)>> {
        Box::pin(self.patch(p, patch))
    }

    fn get_props<'a>(&'a self, p: &'a DavPath, content: bool) -> FsFuture<'a, Vec<DavProp>> {
        Box::pin(async move {
            let path = path(p)?;
            self.require(&path, "get")?;
            Ok(self
                .properties(&path)
                .await?
                .into_iter()
                .map(|p| DavProp {
                    name: p.name,
                    prefix: None,
                    namespace: Some(p.namespace),
                    xml: content.then_some(p.value),
                })
                .collect())
        })
    }

    fn get_prop<'a>(&'a self, p: &'a DavPath, prop: DavProp) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let path = path(p)?;
            self.require(&path, "get")?;
            self.properties(&path)
                .await?
                .into_iter()
                .find(|p| {
                    p.name == prop.name
                        && p.namespace == prop.namespace.as_deref().unwrap_or_default()
                })
                .map(|p| p.value)
                .ok_or(FsError::NotFound)
        })
    }
}
