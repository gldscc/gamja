use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Time {
    pub seconds: i64,
    pub nanos: u32,
}

impl Time {
    pub fn now() -> Self {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            seconds: time.as_secs().min(i64::MAX as u64) as i64,
            nanos: time.subsec_nanos(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attributes {
    pub inode: u64,
    pub generation: u64,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub change: u64,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    pub exclusive_verifier: Option<[u8; 8]>,
}

#[derive(Debug, Clone, Default)]
pub struct SetAttributes {
    pub size: Option<u64>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<Time>,
    pub mtime: Option<Time>,
    pub atime_now: bool,
    pub mtime_now: bool,
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DirectoryEntry {
    pub cookie: u64,
    pub name: String,
    pub inode: u64,
}

#[derive(Debug, Clone)]
pub struct DirectoryPage {
    pub entries: Vec<DirectoryEntry>,
    pub eof: bool,
}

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
    pub attrs: Attributes,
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
        self.attrs.ctime = Time::now();
        if data {
            self.attrs.mtime = self.attrs.ctime;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub enum EntryCondition {
    Any,
    Missing,
    Version {
        inode: u64,
        generation: u64,
        change: u64,
    },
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
