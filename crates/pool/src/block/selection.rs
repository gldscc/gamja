use model::{Error, Result};
use std::path::Path;

#[cfg(not(feature = "journal-pipeline-experiment"))]
pub(super) const PIPELINE_FEATURE_REQUIRED: &str =
    "pipeline journal requires journal-pipeline-experiment";

#[derive(Clone, Copy)]
pub enum JournalChoice<'a> {
    Direct,
    Sector(&'a Path),
    #[cfg(feature = "journal-pipeline-experiment")]
    Pipeline(&'a Path),
}

impl<'a> JournalChoice<'a> {
    pub fn select(directory: Option<&'a Path>, pipeline: bool) -> Result<Self> {
        match (directory, pipeline) {
            (None, false) => Ok(Self::Direct),
            (Some(path), false) => Ok(Self::Sector(path)),
            (None, true) => Err(Error::InvalidArgument(
                "pipeline_journal requires a journal directory",
            )),
            #[cfg(feature = "journal-pipeline-experiment")]
            (Some(path), true) => Ok(Self::Pipeline(path)),
            #[cfg(not(feature = "journal-pipeline-experiment"))]
            (Some(_), true) => Err(Error::InvalidArgument(PIPELINE_FEATURE_REQUIRED)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_requires_a_directory_and_explicit_build_support() {
        assert!(JournalChoice::select(None, true).is_err());
        assert_eq!(
            JournalChoice::select(Some(Path::new("pipeline")), true).is_ok(),
            cfg!(feature = "journal-pipeline-experiment")
        );
    }
}
