use super::{State, body};
use crate::FileKind;
use auth::user::storage::{Binding, Node};
use contracts::files::FilesError;
use model::{Error, Result};
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Debug)]
pub(crate) struct Destination {
    pub(crate) path: String,
    pub(crate) existing: Option<Node>,
}

/// The request operation before its headers and storage context are resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OperationKind {
    Read,
    Inspect,
    Put,
    Mutate,
    Delete,
    Copy,
    Move,
    Lock,
}

impl OperationKind {
    pub(super) fn is_write(self) -> bool {
        !matches!(self, Self::Read | Self::Inspect)
    }

    pub(super) fn has_destination(self) -> bool {
        matches!(self, Self::Copy | Self::Move)
    }

    pub(super) fn resolve(
        self,
        headers: &http::HeaderMap,
        destination: Option<Destination>,
        collection_epoch: Option<u64>,
    ) -> Result<WebdavOperation> {
        match self {
            Self::Read => Ok(WebdavOperation::Read),
            Self::Inspect => Ok(WebdavOperation::Inspect),
            Self::Put => Ok(WebdavOperation::Put {
                content_type: headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("application/octet-stream")
                    .into(),
            }),
            Self::Mutate => Ok(WebdavOperation::Mutate),
            Self::Delete => Ok(WebdavOperation::Delete),
            Self::Copy => Ok(WebdavOperation::Copy {
                destination: destination
                    .ok_or(Error::InvalidArgument("Destination required".into()))?,
                collection_epoch,
                recursive: headers.get("depth").is_none_or(|v| v != "0"),
            }),
            Self::Move => Ok(WebdavOperation::Move {
                destination: destination
                    .ok_or(Error::InvalidArgument("Destination required".into()))?,
                collection_epoch,
            }),
            Self::Lock => Ok(WebdavOperation::Lock),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum WebdavOperation {
    Read,
    Inspect,
    Put {
        content_type: String,
    },
    Mutate,
    Delete,
    Copy {
        destination: Destination,
        collection_epoch: Option<u64>,
        recursive: bool,
    },
    Move {
        destination: Destination,
        collection_epoch: Option<u64>,
    },
    Lock,
}

impl WebdavOperation {
    pub(crate) fn is_put(&self) -> bool {
        matches!(self, Self::Put { .. })
    }

    pub(crate) fn is_read_attachment(&self) -> bool {
        matches!(self, Self::Read)
    }

    pub(crate) fn is_delete(&self) -> bool {
        matches!(self, Self::Delete)
    }

    pub(crate) fn is_copy(&self) -> bool {
        matches!(self, Self::Copy { .. })
    }

    pub(crate) fn content_type(&self) -> &str {
        match self {
            Self::Put { content_type } => content_type,
            _ => "application/octet-stream",
        }
    }

    pub(crate) fn destination(&self) -> Option<&Destination> {
        match self {
            Self::Copy { destination, .. } | Self::Move { destination, .. } => Some(destination),
            _ => None,
        }
    }

    pub(crate) fn collection_epoch(&self) -> Option<u64> {
        match self {
            Self::Copy {
                collection_epoch, ..
            }
            | Self::Move {
                collection_epoch, ..
            } => *collection_epoch,
            _ => None,
        }
    }

    pub(crate) fn is_recursive_copy(&self) -> bool {
        matches!(
            self,
            Self::Copy {
                recursive: true,
                ..
            }
        )
    }

    pub(crate) fn target_version_for(&self, target_path: &str) -> Option<String> {
        self.destination()
            .filter(|dest| dest.path == target_path)
            .and_then(|dest| dest.existing.as_ref())
            .map(|node| node.version.clone())
    }

    pub(crate) fn should_copy_collection(
        &self,
        target_path: &str,
        source_node: Option<&Node>,
    ) -> bool {
        matches!(self, Self::Copy { destination, .. } if destination.path == target_path)
            && FileKind::of_opt(source_node).is_some_and(FileKind::is_dir)
    }

    pub(crate) fn is_deferred_destination(&self, path: &str) -> bool {
        let Some(Destination {
            path: target,
            existing: Some(node),
        }) = self.destination()
        else {
            return false;
        };
        path == target
            || (FileKind::of(node).is_dir()
                && path
                    .strip_prefix(target.as_str())
                    .is_some_and(|rest| rest.starts_with('/')))
    }

    pub(crate) fn is_deferred_lock_destination(&self, path: &str) -> bool {
        self.destination()
            .is_some_and(|dest| dest.path == path && dest.existing.is_some())
    }
}

#[derive(Clone, Debug)]
pub(crate) enum LifecyclePhase {
    ReceivingBody,
    Ready,
    Published(Node),
    CollectionCompleted,
    Conflicted,
    Cancelled,
}

impl LifecyclePhase {
    fn label(&self) -> &'static str {
        match self {
            Self::ReceivingBody => "receiving_body",
            Self::Ready => "ready",
            Self::Published(_) => "published",
            Self::CollectionCompleted => "collection_completed",
            Self::Conflicted => "conflicted",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LifecycleError {
    pub(crate) from: &'static str,
    pub(crate) action: &'static str,
}

pub(crate) struct RequestLifecycle {
    phase: Mutex<LifecyclePhase>,
    cancel_signal: AtomicBool,
}

impl RequestLifecycle {
    pub(crate) fn receiving_body() -> Self {
        Self {
            phase: Mutex::new(LifecyclePhase::ReceivingBody),
            cancel_signal: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn ready() -> Self {
        Self {
            phase: Mutex::new(LifecyclePhase::Ready),
            cancel_signal: AtomicBool::new(false),
        }
    }

    pub(crate) fn complete_body(&self) -> std::result::Result<(), LifecycleError> {
        let mut phase = self.phase.lock();
        match &*phase {
            LifecyclePhase::ReceivingBody => {
                *phase = LifecyclePhase::Ready;
                Ok(())
            }
            other => Err(LifecycleError {
                from: other.label(),
                action: "complete_body",
            }),
        }
    }

    pub(crate) fn publish(&self, node: Node) -> std::result::Result<(), LifecycleError> {
        let mut phase = self.phase.lock();
        match &*phase {
            LifecyclePhase::Ready => {
                *phase = LifecyclePhase::Published(node);
                Ok(())
            }
            other => Err(LifecycleError {
                from: other.label(),
                action: "publish",
            }),
        }
    }

    pub(crate) fn complete_collection(&self) -> std::result::Result<(), LifecycleError> {
        let mut phase = self.phase.lock();
        match &*phase {
            LifecyclePhase::Ready => {
                *phase = LifecyclePhase::CollectionCompleted;
                Ok(())
            }
            other => Err(LifecycleError {
                from: other.label(),
                action: "complete_collection",
            }),
        }
    }

    pub(crate) fn mark_conflict(&self) -> std::result::Result<(), LifecycleError> {
        let mut phase = self.phase.lock();
        match &*phase {
            LifecyclePhase::ReceivingBody | LifecyclePhase::Ready | LifecyclePhase::Conflicted => {
                *phase = LifecyclePhase::Conflicted;
                Ok(())
            }
            other => Err(LifecycleError {
                from: other.label(),
                action: "mark_conflict",
            }),
        }
    }

    pub(crate) fn cancel(&self) {
        self.cancel_signal.store(true, Ordering::Release);
        *self.phase.lock() = LifecyclePhase::Cancelled;
    }

    pub(crate) fn cancel_signal(&self) -> &AtomicBool {
        &self.cancel_signal
    }

    pub(crate) fn is_body_complete(&self) -> bool {
        matches!(
            &*self.phase.lock(),
            LifecyclePhase::Ready
                | LifecyclePhase::Published(_)
                | LifecyclePhase::CollectionCompleted
        )
    }

    pub(crate) fn is_collection_done(&self) -> bool {
        matches!(&*self.phase.lock(), LifecyclePhase::CollectionCompleted)
    }

    pub(crate) fn published_node(&self) -> Option<Node> {
        match &*self.phase.lock() {
            LifecyclePhase::Published(node) => Some(node.clone()),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn phase(&self) -> LifecyclePhase {
        self.phase.lock().clone()
    }
}

/// Which [`model::Error::Conflict`] the filesystem port reported, decoded through the shared
/// [`FilesError`] sentinel codec so the HTTP status reflects the real cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConflictKind {
    /// The name already exists.
    Exists,
    /// A directory still has children.
    NotEmpty,
    /// The node changed between lookup and commit (lost race with another writer).
    Stale,
    /// Any other conflict.
    Other,
}

impl ConflictKind {
    pub(crate) fn of(error: &Error) -> Option<Self> {
        let Error::Conflict(_) = error else {
            return None;
        };
        Some(match FilesError::from(error.duplicate()) {
            FilesError::Exists => Self::Exists,
            FilesError::NotEmpty => Self::NotEmpty,
            FilesError::Stale => Self::Stale,
            _ => Self::Other,
        })
    }
}

pub(crate) struct ScopeParams {
    pub(crate) state: Arc<State>,
    pub(crate) auth: Arc<auth::webdav::Context>,
    pub(crate) share: String,
    pub(crate) binding: Arc<Binding>,
    pub(crate) source: String,
    pub(crate) source_node: Option<Node>,
    pub(crate) operation: WebdavOperation,
    pub(crate) mutation: Arc<body::Mutation>,
}

pub(crate) struct Scope {
    state: Arc<State>,
    auth: Arc<auth::webdav::Context>,
    share: String,
    binding: Arc<Binding>,
    source: String,
    source_node: Option<Node>,
    operation: WebdavOperation,
    lifecycle: RequestLifecycle,
    conflict: Mutex<Option<ConflictKind>>,
    _mutation: Arc<body::Mutation>,
}

impl Scope {
    pub(crate) fn new(params: ScopeParams) -> Self {
        Self {
            state: params.state,
            auth: params.auth,
            share: params.share,
            binding: params.binding,
            source: params.source,
            source_node: params.source_node,
            operation: params.operation,
            lifecycle: RequestLifecycle::receiving_body(),
            conflict: Mutex::new(None),
            _mutation: params.mutation,
        }
    }

    pub(crate) fn state(&self) -> &Arc<State> {
        &self.state
    }

    pub(crate) fn auth(&self) -> &Arc<auth::webdav::Context> {
        &self.auth
    }

    pub(crate) fn share(&self) -> &str {
        &self.share
    }

    pub(crate) fn binding(&self) -> &Arc<Binding> {
        &self.binding
    }

    pub(crate) fn source(&self) -> &str {
        &self.source
    }

    pub(crate) fn source_node(&self) -> Option<&Node> {
        self.source_node.as_ref()
    }

    pub(crate) fn operation(&self) -> &WebdavOperation {
        &self.operation
    }

    pub(crate) fn cancel(&self) {
        self.lifecycle.cancel();
    }

    pub(crate) fn cancel_signal(&self) -> &AtomicBool {
        self.lifecycle.cancel_signal()
    }

    pub(crate) fn complete_body(&self) -> std::result::Result<(), LifecycleError> {
        self.lifecycle.complete_body()
    }

    pub(crate) fn is_body_complete(&self) -> bool {
        self.lifecycle.is_body_complete()
    }

    /// Record a filesystem conflict: blocks further commits of this request and keeps the
    /// latest conflict cause for the response status.
    pub(crate) fn mark_conflict(&self, kind: ConflictKind) {
        let _ = self.lifecycle.mark_conflict();
        *self.conflict.lock() = Some(kind);
    }

    /// The latest conflict cause, if the filesystem reported one.
    pub(crate) fn conflict(&self) -> Option<ConflictKind> {
        *self.conflict.lock()
    }

    pub(crate) fn complete_collection(&self) -> std::result::Result<(), LifecycleError> {
        self.lifecycle.complete_collection()
    }

    pub(crate) fn is_collection_copy_done(&self, path: &str) -> bool {
        self.operation.is_copy() && self.lifecycle.is_collection_done() && path == self.source
    }

    pub(crate) fn published_node(&self) -> Option<Node> {
        self.lifecycle.published_node()
    }

    pub(crate) fn publish_node(&self, node: Node) -> std::result::Result<(), LifecycleError> {
        self.lifecycle.publish(node)
    }

    pub(crate) fn deferred_destination(&self, path: &str) -> bool {
        self.operation.is_deferred_destination(path)
    }

    pub(crate) fn is_deferred_lock_destination(&self, path: &str) -> bool {
        self.operation.is_deferred_lock_destination(path)
    }

    pub(crate) fn allowed(&self, path: &str, action: &str) -> bool {
        self.auth.permissions.allows(&self.share, path, action)
    }

    pub(crate) fn check(&self, path: &str, action: &str) -> Result<()> {
        if !self.allowed(path, action) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn test_scope(state: Arc<State>, owner: &str) -> Arc<Scope> {
    test_scope_with_binding(state, owner, "1")
}

#[cfg(test)]
pub(crate) fn test_scope_with_binding(state: Arc<State>, owner: &str, id: &str) -> Arc<Scope> {
    test_scope_inner(state, owner, id, String::new(), None, WebdavOperation::Lock)
}

#[cfg(test)]
pub(crate) fn test_scope_with_op(
    state: Arc<State>,
    owner: &str,
    source: String,
    source_node: Option<Node>,
    operation: WebdavOperation,
) -> Arc<Scope> {
    test_scope_inner(state, owner, "1", source, source_node, operation)
}

#[cfg(test)]
fn test_scope_inner(
    state: Arc<State>,
    owner: &str,
    binding_id: &str,
    source: String,
    source_node: Option<Node>,
    operation: WebdavOperation,
) -> Arc<Scope> {
    struct All;
    impl auth::webdav::Permissions for All {
        fn allows(&self, _: &str, _: &str, _: &str) -> bool {
            true
        }
        fn subtree(&self, _: &str, _: &str, _: &[&str]) -> bool {
            true
        }
    }
    Arc::new(Scope {
        state,
        auth: Arc::new(auth::webdav::Context {
            owner: owner.into(),
            origin: "https://storage.test".into(),
            permissions: Arc::new(All),
            admission: Arc::new(tokio::sync::Semaphore::new(8))
                .try_acquire_owned()
                .unwrap(),
        }),
        share: "test".into(),
        binding: Arc::new(Binding {
            id: binding_id.into(),
            lease: Arc::new(()),
        }),
        source,
        source_node,
        operation,
        lifecycle: RequestLifecycle::ready(),
        conflict: Mutex::new(None),
        _mutation: Arc::new(body::Mutation {
            _tree: None,
            _paths: Vec::new(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(name: &str, kind: &str, version: &str) -> Node {
        Node {
            name: name.into(),
            kind: kind.into(),
            size: 16,
            modified_unix_seconds: 100,
            mode: 0o644,
            uid: 0,
            gid: 0,
            version: version.into(),
        }
    }

    #[test]
    fn lifecycle_publish_requires_completed_body_and_allows_only_once() {
        let lifecycle = RequestLifecycle::receiving_body();
        let node = sample_node("file.txt", "file", "v1");

        assert!(!lifecycle.is_body_complete());
        assert!(lifecycle.publish(node.clone()).is_err());
        assert!(lifecycle.complete_collection().is_err());

        lifecycle.complete_body().unwrap();
        assert!(lifecycle.is_body_complete());
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Ready));
        assert!(lifecycle.complete_body().is_err());

        lifecycle.publish(node.clone()).unwrap();
        let published = lifecycle.published_node().unwrap();
        assert_eq!(published.name, node.name);
        assert_eq!(published.version, node.version);
        assert!(lifecycle.is_body_complete());
        assert!(lifecycle.publish(node).is_err());
        assert!(lifecycle.complete_collection().is_err());
        assert!(lifecycle.mark_conflict().is_err());

        lifecycle.cancel();
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Cancelled));
        assert!(lifecycle.cancel_signal().load(Ordering::Acquire));
        assert!(!lifecycle.is_body_complete());
    }

    #[test]
    fn lifecycle_collection_completion_blocks_further_commits() {
        let lifecycle = RequestLifecycle::receiving_body();
        lifecycle.complete_body().unwrap();
        lifecycle.complete_collection().unwrap();

        assert!(lifecycle.is_collection_done());
        assert!(lifecycle.is_body_complete());
        assert!(lifecycle.complete_collection().is_err());
        assert!(
            lifecycle
                .publish(sample_node("dir", "directory", "v1"))
                .is_err()
        );
        assert!(lifecycle.mark_conflict().is_err());

        lifecycle.cancel();
        assert!(!lifecycle.is_collection_done());
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Cancelled));
    }

    #[test]
    fn lifecycle_conflict_and_cancel_reject_commits() {
        let lifecycle = RequestLifecycle::receiving_body();
        lifecycle.mark_conflict().unwrap();
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Conflicted));
        assert!(!lifecycle.is_body_complete());
        lifecycle.mark_conflict().unwrap();
        assert!(lifecycle.complete_body().is_err());
        assert!(lifecycle.publish(sample_node("a", "file", "v1")).is_err());
        assert!(lifecycle.complete_collection().is_err());

        lifecycle.cancel();
        assert!(!matches!(lifecycle.phase(), LifecyclePhase::Conflicted));
        assert!(lifecycle.mark_conflict().is_err());
        assert!(lifecycle.complete_body().is_err());
        lifecycle.cancel();
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Cancelled));
    }

    #[test]
    fn webdav_operation_guards_destination_and_collection_semantics() {
        let dir_node = sample_node("dst", "directory", "v2");
        let copy = WebdavOperation::Copy {
            destination: Destination {
                path: "dst".into(),
                existing: Some(dir_node.clone()),
            },
            collection_epoch: Some(42),
            recursive: true,
        };
        assert!(copy.is_copy());
        assert!(!copy.is_put());
        assert!(copy.is_recursive_copy());
        assert_eq!(copy.collection_epoch(), Some(42));
        assert_eq!(copy.target_version_for("dst"), Some("v2".into()));
        assert_eq!(copy.target_version_for("other"), None);
        assert!(copy.should_copy_collection("dst", Some(&dir_node)));
        assert!(!copy.should_copy_collection("dst", Some(&sample_node("f", "file", "v1"))));
        assert!(copy.is_deferred_destination("dst"));
        assert!(copy.is_deferred_destination("dst/child"));
        assert!(!copy.is_deferred_destination("dst2"));
        assert!(copy.is_deferred_lock_destination("dst"));
        assert!(!copy.is_deferred_lock_destination("dst/child"));

        let put = WebdavOperation::Put {
            content_type: "text/plain".into(),
        };
        assert!(put.is_put());
        assert_eq!(put.content_type(), "text/plain");
        assert!(put.destination().is_none());
        assert_eq!(put.collection_epoch(), None);
        assert!(!put.is_deferred_destination("dst"));
    }
}
