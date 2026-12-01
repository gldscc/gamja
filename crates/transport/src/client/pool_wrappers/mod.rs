//! Hot-swapping pooled wrappers for Objects, State, Files, Catalog, and AgentAdmin.

/// Generates hot-swapping forwarding methods that resolve `self.current()?` on each call.
///
/// Works for both trait `impl` methods (omit visibility) and inherent `pub` methods while
/// allowing custom intercepted methods to remain normal Rust code in the same `impl` block.
macro_rules! delegate_pooled {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis fn $method:ident(&self $(, $arg:ident : $arg_ty:ty )* $(,)?) -> $ret:ty;
        )+
    ) => {
        $(
            $(#[$meta])*
            $vis fn $method(&self $(, $arg : $arg_ty )*) -> $ret {
                self.current()?.$method($($arg),*)
            }
        )+
    };
}

mod files;
mod objects;
mod services;

pub use files::PooledFilesClient;
pub use objects::PooledObjectClient;
pub use services::{PooledAgentClient, PooledCatalogClient, PooledStateClient};
