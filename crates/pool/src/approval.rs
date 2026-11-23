//! Logical conflict resources carried by the Pool's shared Store executor.
use volume::journal::approval::Access;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Resource {
    Block(u32, [u8; 16]),
    FilesInode(u64, u64),
    FilesData(u64, u64),
}

pub enum Footprint {
    Single([Access<Resource>; 1]),
    InodeAndData([Access<Resource>; 2]),
}

impl AsRef<[Access<Resource>]> for Footprint {
    fn as_ref(&self) -> &[Access<Resource>] {
        match self {
            Self::Single(range) => range,
            Self::InodeAndData(ranges) => ranges,
        }
    }
}
