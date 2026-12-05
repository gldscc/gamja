//! Server handlers for `/v1/files`, `/v1/files/read`, and `/v1/files/write`
//! (`contracts::files::FilesPort`, commands `60..=79`).

mod io;
mod meta;
#[cfg(test)]
mod tests;

pub(super) use io::{read, write};
pub(super) use meta::call;
