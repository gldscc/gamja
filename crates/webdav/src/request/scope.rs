use super::{State, body};
use auth::user::storage::{Binding, Node};
use model::{Error, MutexExt, Result};
use std::sync::{Arc, atomic::AtomicBool};

pub(crate) struct Scope {
    pub state: Arc<State>,
    pub auth: Arc<auth::webdav::Context>,
    pub share: String,
    pub binding: Arc<Binding>,
    pub cancel: Arc<AtomicBool>,
    pub body_complete: Arc<AtomicBool>,
    pub put: bool,
    pub content_type: String,
    pub source: String,
    pub source_node: Option<Node>,
    pub collection_epoch: Option<u64>,
    pub recursive: bool,
    pub collection_done: AtomicBool,
    pub destination: Option<(String, Option<Node>)>,
    pub method: String,
    pub conflict: Arc<AtomicBool>,
    pub _mutation: Arc<body::Mutation>,
    pub published: std::sync::Mutex<Option<Node>>,
}

impl Scope {
    pub fn published_node(&self) -> Option<Node> {
        self.published.lock_or_recover().clone()
    }

    pub fn set_published(&self, node: Node) {
        *self.published.lock_or_recover() = Some(node);
    }

    pub fn allowed(&self, path: &str, action: &str) -> bool {
        self.auth.permissions.allows(&self.share, path, action)
    }

    pub fn check(&self, path: &str, action: &str) -> Result<()> {
        if !self.allowed(path, action) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn test_scope(state: Arc<State>, owner: &str) -> Arc<Scope> {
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
            id: "1".into(),
            lease: Arc::new(()),
        }),
        cancel: Arc::new(AtomicBool::new(false)),
        body_complete: Arc::new(AtomicBool::new(true)),
        put: false,
        content_type: "application/octet-stream".into(),
        source: String::new(),
        source_node: None,
        collection_epoch: None,
        recursive: true,
        collection_done: AtomicBool::new(false),
        destination: None,
        method: "LOCK".into(),
        conflict: Arc::new(AtomicBool::new(false)),
        published: std::sync::Mutex::new(None),
        _mutation: Arc::new(body::Mutation {
            _tree: None,
            _paths: Vec::new(),
        }),
    })
}
