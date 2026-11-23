use std::path::Path;

#[derive(Clone, Copy)]
pub enum JournalChoice<'a> {
    Direct,
    Sector(&'a Path),
}

impl<'a> JournalChoice<'a> {
    pub fn select(directory: Option<&'a Path>) -> Self {
        directory.map_or(Self::Direct, Self::Sector)
    }
}
