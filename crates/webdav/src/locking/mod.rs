//! Bounded persistent DAV locks. They govern DAV clients; NFS keeps its own locking protocol.
mod store;
mod system;

use crate::request::Scope;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct Locks {
    pub(super) scope: Arc<Scope>,
    pub(super) scope_key: Arc<str>,
    #[cfg(test)]
    pub(super) prefix: Arc<str>,
}

impl std::fmt::Debug for Locks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeDavLocks")
    }
}

impl Locks {
    pub(crate) fn new(scope: Arc<Scope>) -> Self {
        let scope_key: Arc<str> = model::encoding::uri_encode(scope.binding().id.as_bytes()).into();
        #[cfg(test)]
        let prefix: Arc<str> = format!("l/{scope_key}/").into();
        Self {
            scope,
            scope_key,
            #[cfg(test)]
            prefix,
        }
    }

    #[cfg(test)]
    pub(crate) fn prefix(&self) -> &str {
        &self.prefix
    }

    #[cfg(test)]
    pub(crate) fn scope_key(&self) -> &str {
        &self.scope_key
    }
}

#[cfg(test)]
use super::*;
#[cfg(test)]
use dav_server::{davpath::DavPath, ls::*};
#[cfg(test)]
use store::{MAX_LOCKS, MAX_PRUNE_PER_SCAN, Record, now, prune_expired};
#[cfg(test)]
use system::covers;

#[cfg(test)]
mod tests;
