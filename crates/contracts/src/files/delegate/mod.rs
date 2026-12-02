//! Declarative delegation macros for [`crate::files::FilesPort`] and its segregated sub-ports.
//!
//! Coarse sub-port macros (fully backward-compatible):
//! - [`crate::delegate_files_meta_port!`] (also accepts capability groups `namespace_read`,
//!   `namespace_write`, `handle`, or `all`)
//! - [`crate::delegate_files_io_port!`] (also accepts capability groups `read_io`, `write_io`,
//!   or `all`)
//! - [`crate::delegate_files_property_port!`]
//! - [`crate::delegate_files_tree_port!`]
//!
//! Fine-grained Level-2 ISP sub-port macros (sharing the exact same method emitters without
//! duplicating signatures):
//! - [`crate::delegate_files_namespace_read_port!`]
//! - [`crate::delegate_files_namespace_write_port!`]
//! - [`crate::delegate_files_handle_port!`]
//! - [`crate::delegate_files_read_io_port!`]
//! - [`crate::delegate_files_write_io_port!`]

mod io;
mod meta;
