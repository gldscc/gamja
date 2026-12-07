//! `:7000` multi-disk request routing across healthy [`pool::MicroStoreShard`] instances.
#![forbid(unsafe_code)]

mod block;
mod object;
mod table;
mod table_batch;
mod table_ops;

#[cfg(test)]
mod tests;

pub use block::{ApprovalBlockBinding, MicroStoreBlockRouter, MicroStoreBlockRouterConfig};
pub use object::{MicroStoreObjectRouter, MicroStoreObjectScope};
pub use table::MicroStoreTableRouter;
