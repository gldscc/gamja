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
            scope.conflict.store(true, Ordering::Release);
            FsError::Exists
        }
        Error::InvalidArgument(_) => FsError::Forbidden,
        Error::ResourceExhausted(_) => FsError::InsufficientStorage,
        _ => FsError::GeneralFailure,
    }
}
impl Files {
    async fn node(&self, path: &str) -> FsResult<Node> {
        if path == self.0.source {
            if let Some(n) = self.0.published_node() {
                return Ok(n);
            }
            if let Some(n) = &self.0.source_node {
                return Ok(n.clone());
            }
        }
        let f = self.0.state.files.clone();
        let s = self.0.share.clone();
        let p = path.to_owned();
        let lease = self.0.binding.clone();
        self.0
            .state
            .work(move || {
                let _lease = lease;
                f.stat(&s, &p)
            })
            .await
            .map_err(|e| error(&self.0, e))
    }
    fn require(&self, path: &str, action: &str) -> FsResult<()> {
        self.0.check(path, action).map_err(|e| error(&self.0, e))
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
            let f = self.0.state.files.clone();
            let s = self.0.share.clone();
            let path = p.clone();
            let lease = self.0.binding.clone();
            node = self
                .0
                .state
                .work(move || {
                    let _lease = lease;
                    f.stat(&s, &path)
                })
                .await
                .map_err(|e| error(&self.0, e))?;
        }
        let scope = self.0.clone();
        let s = scope.share.clone();
        let f = scope.state.files.clone();
        self.0
            .state
            .work(move || {
                let result = f.delete(&s, &p, &node.version);
                drop(scope);
                result
            })
            .await
            .map_err(|e| error(&self.0, e))
    }
}
impl DavFileSystem for Files {
    fn open<'a>(&'a self, p: &'a DavPath, o: OpenOptions) -> FsFuture<'a, Box<dyn DavFile>> {
        Box::pin(async move { file::open(self, path(p)?, o).await })
    }
    fn metadata<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        Box::pin(async move {
            let p = path(p)?;
            let node = self.node(&p).await?;
            let object = if node.kind == "directory" && !p.is_empty() {
                format!("{p}/")
            } else {
                p.clone()
            };
            if !["get", "put", "delete", "mkdir"]
                .iter()
                .any(|a| self.0.allowed(&p, a))
                && !self.0.allowed(&object, "list")
            {
                return Err(FsError::Forbidden);
            }
            Ok(Box::new(Metadata(node, self.0.binding.id.clone())) as Box<dyn DavMetaData>)
        })
    }
    fn symlink_metadata<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        DavFileSystem::metadata(self, p)
    }
    fn read_dir<'a>(
        &'a self,
        p: &'a DavPath,
        _: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        Box::pin(async move {
            let p = path(p)?;
            if self.deferred_destination(&p)
                || (self.0.method == "COPY"
                    && self.0.collection_done.load(Ordering::Acquire)
                    && p == self.0.source)
            {
                return Ok(Box::pin(stream::empty()) as FsStream<Box<dyn DavDirEntry>>);
            }
            let resource = if p.is_empty() {
                p.clone()
            } else {
                format!("{p}/")
            };
            self.require(&resource, "list")?;
            let fs = self.clone();
            let initial = (fs, p, None, None, Vec::<Node>::new().into_iter(), false);
            let stream = stream::try_unfold(
                initial,
                |(fs, p, mut after, mut version, mut pending, mut eof)| async move {
                    loop {
                        if let Some(node) = pending.next() {
                            let child = if p.is_empty() {
                                node.name.clone()
                            } else {
                                format!("{p}/{}", node.name)
                            };
                            let resource = if node.kind == "directory" {
                                format!("{child}/")
                            } else {
                                child
                            };
                            if node.kind != "symlink"
                                && !node.name.chars().any(char::is_control)
                                && fs.0.allowed(
                                    &resource,
                                    if node.kind == "directory" {
                                        "list"
                                    } else {
                                        "get"
                                    },
                                )
                            {
                                return Ok(Some((
                                    Box::new(Entry(node, fs.0.binding.id.clone()))
                                        as Box<dyn DavDirEntry>,
                                    (fs, p, after, version, pending, eof),
                                )));
                            }
                            continue;
                        }
                        if eof {
                            return Ok(None);
                        }
                        let files = fs.0.state.files.clone();
                        let share = fs.0.share.clone();
                        let directory = p.clone();
                        let cursor = after.clone();
                        let held = fs.0.binding.clone();
                        let page =
                            fs.0.state
                                .work(move || {
                                    let _held = held;
                                    files.list(&share, &directory, cursor.as_deref(), 64)
                                })
                                .await
                                .map_err(|e| error(&fs.0, e))?;
                        if fs.0.method != "DELETE"
                            && version.as_ref().is_some_and(|v| v != &page.version)
                        {
                            return Err(FsError::GeneralFailure);
                        }
                        version = Some(page.version);
                        eof = page.next_cursor.is_none();
                        after = page.next_cursor;
                        pending = page.entries.into_iter();
                    }
                },
            );
            Ok(Box::pin(stream) as FsStream<Box<dyn DavDirEntry>>)
        })
    }
    fn create_dir<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let p = path(p)?;
            if p.is_empty() {
                return Err(FsError::Forbidden);
            }
            self.require(&p, "mkdir")?;
            if self.0.method == "COPY"
                && self
                    .0
                    .source_node
                    .as_ref()
                    .is_some_and(|n| n.kind == "directory")
                && self
                    .0
                    .destination
                    .as_ref()
                    .is_some_and(|(target, _)| *target == p)
            {
                return self.copy_collection(p).await;
            }
            let scope = self.0.clone();
            let f = scope.state.files.clone();
            let s = scope.share.clone();
            self.0
                .state
                .work(move || {
                    let result = f.mkdir(&s, &p);
                    drop(scope);
                    result
                })
                .await
                .map_err(|e| error(&self.0, e))
        })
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
impl Files {
    async fn relocate(&self, from: String, to: String, moving: bool) -> FsResult<()> {
        self.require(&from, if moving { "delete" } else { "get" })?;
        self.require(&to, "put")?;
        let node = self.node(&from).await?;
        let scope = self.0.clone();
        let f = scope.state.files.clone();
        let s = scope.share.clone();
        let target = self
            .0
            .destination
            .as_ref()
            .filter(|(p, _)| *p == to)
            .and_then(|(_, n)| n.as_ref())
            .map(|n| n.version.clone());
        let collection_epoch = if moving && node.kind == "directory" {
            Some(self.0.collection_epoch.ok_or(FsError::GeneralFailure)?)
        } else {
            None
        };
        let permit = self
            .0
            .state
            .transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| FsError::InsufficientStorage)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("dav-copy".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let _permit = permit;
                let result = if let Some(epoch) = collection_epoch {
                    match f.as_collection() {
                        Some(collections) => collections
                            .move_collection(
                                auth::user::storage::Collection {
                                    share: &s,
                                    source: &from,
                                    source_version: &node.version,
                                    target: &to,
                                    target_version: target.as_deref(),
                                    epoch,
                                    recursive: true,
                                },
                                &scope.cancel,
                            )
                            .map(|_| ()),
                        None => Err(model::Error::InvalidArgument(
                            "collection transactions unsupported",
                        )),
                    }
                } else if moving {
                    f.move_conditional(
                        &s,
                        &from,
                        &node.version,
                        &to,
                        target.as_deref(),
                        &scope.cancel,
                    )
                    .map(|_| ())
                } else {
                    f.copy_conditional(
                        &s,
                        &from,
                        &node.version,
                        &to,
                        target.as_deref(),
                        &scope.cancel,
                    )
                    .map(|_| ())
                };
                let _ = tx.send(result);
            })
            .map_err(|_| FsError::GeneralFailure)?;
        rx.await
            .map_err(|_| FsError::GeneralFailure)?
            .map_err(|e| error(&self.0, e))
    }
}
