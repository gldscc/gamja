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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub cookie: u64,
    pub name: String,
    pub inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl From<contracts::files::FileKind> for Kind {
    fn from(kind: contracts::files::FileKind) -> Self {
        match kind {
            contracts::files::FileKind::File => Self::File,
            contracts::files::FileKind::Directory => Self::Directory,
            contracts::files::FileKind::Symlink => Self::Symlink,
        }
    }
}

impl From<Kind> for contracts::files::FileKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::File => Self::File,
            Kind::Directory => Self::Directory,
            Kind::Symlink => Self::Symlink,
        }
    }
}

impl From<contracts::files::FileTime> for Time {
    fn from(time: contracts::files::FileTime) -> Self {
        Self {
            seconds: time.seconds,
            nanos: time.nanos,
        }
    }
}

impl From<Time> for contracts::files::FileTime {
    fn from(time: Time) -> Self {
        Self {
            seconds: time.seconds,
            nanos: time.nanos,
        }
    }
}

impl From<contracts::files::FileAttributes> for Attributes {
    fn from(attrs: contracts::files::FileAttributes) -> Self {
        Self {
            inode: attrs.inode,
            generation: attrs.generation,
            kind: attrs.kind.into(),
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            nlink: attrs.nlink,
            change: attrs.change,
            atime: attrs.atime.into(),
            mtime: attrs.mtime.into(),
            ctime: attrs.ctime.into(),
            exclusive_verifier: attrs.exclusive_verifier,
        }
    }
}

impl From<Attributes> for contracts::files::FileAttributes {
    fn from(attrs: Attributes) -> Self {
        Self {
            inode: attrs.inode,
            generation: attrs.generation,
            kind: attrs.kind.into(),
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            nlink: attrs.nlink,
            change: attrs.change,
            atime: attrs.atime.into(),
            mtime: attrs.mtime.into(),
            ctime: attrs.ctime.into(),
            exclusive_verifier: attrs.exclusive_verifier,
        }
    }
}

impl From<contracts::files::FileSetAttributes> for SetAttributes {
    fn from(attrs: contracts::files::FileSetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target,
        }
    }
}

impl From<&contracts::files::FileSetAttributes> for SetAttributes {
    fn from(attrs: &contracts::files::FileSetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target.clone(),
        }
    }
}

impl From<SetAttributes> for contracts::files::FileSetAttributes {
    fn from(attrs: SetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target,
        }
    }
}

impl From<&SetAttributes> for contracts::files::FileSetAttributes {
    fn from(attrs: &SetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target.clone(),
        }
    }
}

impl From<contracts::files::DirEntry> for DirectoryEntry {
    fn from(entry: contracts::files::DirEntry) -> Self {
        Self {
            cookie: entry.cookie,
            name: entry.name,
            inode: entry.inode,
        }
    }
}

impl From<DirectoryEntry> for contracts::files::DirEntry {
    fn from(entry: DirectoryEntry) -> Self {
        Self {
            cookie: entry.cookie,
            name: entry.name,
            inode: entry.inode,
        }
    }
}

impl From<contracts::files::DirPage> for DirectoryPage {
    fn from(page: contracts::files::DirPage) -> Self {
        Self {
            entries: page.entries.into_iter().map(Into::into).collect(),
            eof: page.eof,
        }
    }
}

impl From<DirectoryPage> for contracts::files::DirPage {
    fn from(page: DirectoryPage) -> Self {
        Self {
            entries: page.entries.into_iter().map(Into::into).collect(),
            eof: page.eof,
        }
    }
}

impl From<contracts::files::EntryCondition> for EntryCondition {
    fn from(condition: contracts::files::EntryCondition) -> Self {
        match condition {
            contracts::files::EntryCondition::Any => Self::Any,
            contracts::files::EntryCondition::Missing => Self::Missing,
            contracts::files::EntryCondition::Version {
                inode,
                generation,
                change,
            } => Self::Version {
                inode,
                generation,
                change,
            },
        }
    }
}

impl From<EntryCondition> for contracts::files::EntryCondition {
    fn from(condition: EntryCondition) -> Self {
        match condition {
            EntryCondition::Any => Self::Any,
            EntryCondition::Missing => Self::Missing,
            EntryCondition::Version {
                inode,
                generation,
                change,
            } => Self::Version {
                inode,
                generation,
                change,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::{
        DirPage, EntryCondition as ContractCondition, FileAttributes, FileKind, FileSetAttributes,
        FileTime,
    };

    #[test]
    fn set_attributes_and_model_types_roundtrip_with_contracts() {
        let full = SetAttributes {
            size: Some(4096),
            mode: Some(0o600),
            uid: Some(500),
            gid: Some(501),
            atime: Some(Time {
                seconds: 10,
                nanos: 20,
            }),
            mtime: Some(Time {
                seconds: 30,
                nanos: 40,
            }),
            atime_now: false,
            mtime_now: true,
            symlink_target: Some("/var/data".to_owned()),
        };
        let via_ref = FileSetAttributes::from(&full);
        let via_owned = FileSetAttributes::from(full.clone());
        assert_eq!(via_ref, via_owned);
        assert_eq!(SetAttributes::from(&via_ref), full);
        assert_eq!(SetAttributes::from(via_owned), full);
        assert_eq!(
            SetAttributes::from(FileSetAttributes::default()),
            SetAttributes::default()
        );

        let attrs = Attributes {
            inode: 99,
            generation: 4,
            kind: Kind::Directory,
            size: 0,
            mode: 0o755,
            uid: 1000,
            gid: 1000,
            nlink: 2,
            change: 11,
            atime: Time {
                seconds: 1,
                nanos: 10,
            },
            mtime: Time {
                seconds: 2,
                nanos: 20,
            },
            ctime: Time {
                seconds: 3,
                nanos: 30,
            },
            exclusive_verifier: None,
        };
        let contract_attrs = FileAttributes::from(attrs.clone());
        assert_eq!(contract_attrs.kind, FileKind::Directory);
        assert_eq!(
            contract_attrs.mtime,
            FileTime {
                seconds: 2,
                nanos: 20
            }
        );
        assert_eq!(Attributes::from(contract_attrs), attrs);

        let page = DirectoryPage {
            entries: vec![DirectoryEntry {
                cookie: 7,
                name: "sub".to_owned(),
                inode: 99,
            }],
            eof: false,
        };
        let contract_page = DirPage::from(page.clone());
        assert_eq!(DirectoryPage::from(contract_page), page);

        for cond in [
            EntryCondition::Any,
            EntryCondition::Missing,
            EntryCondition::Version {
                inode: 1,
                generation: 2,
                change: 3,
            },
        ] {
            let contract_cond = ContractCondition::from(cond);
            assert_eq!(EntryCondition::from(contract_cond), cond);
        }
    }
}
