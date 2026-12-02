use contracts::files::{EntryCondition, FileAttributes, FileTime};
use std::fmt;

#[derive(Debug)]
pub enum Error {
    NotFound,
    Exists,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    Invalid,
    Stale,
    Permission,
    Resource,
    Conflict,
    Storage(::model::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => e.fmt(f),
            other => write!(f, "filesystem: {other:?}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<::model::Error> for Error {
    fn from(e: ::model::Error) -> Self {
        Self::Storage(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Storage(e.into())
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub data_change: u64,
    pub base: Option<::model::PreparedReceipt>,
    pub base_visible: u64,
    pub attrs: FileAttributes,
    pub parent: u64,
    pub target: String,
}

impl Node {
    pub(crate) fn check_version(&self, generation: u64, change: u64) -> Result<()> {
        if self.attrs.generation != generation || self.attrs.change != change {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn touch(&mut self, data: bool) -> Result<()> {
        self.attrs.change = self.attrs.change.checked_add(1).ok_or(Error::Resource)?;
        if data {
            self.data_change = self.attrs.change;
        }
        self.attrs.ctime = FileTime::now();
        if data {
            self.attrs.mtime = self.attrs.ctime;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct TreeEntry<'a> {
    pub parent: u64,
    pub name: &'a str,
    pub condition: EntryCondition,
}
#[derive(Clone, Copy)]
pub struct TreeEdit<'a> {
    pub source: TreeEntry<'a>,
    pub target: TreeEntry<'a>,
    pub epoch: u64,
    pub recursive: bool,
}
