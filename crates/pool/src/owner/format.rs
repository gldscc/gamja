use model::{Error, Result};

pub(crate) const FORMAT_KEY: &[u8] = b"\x80pool/format";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PoolFormat {
    Base,
    LegacyS3,
    DirectS3,
    FilesBound,
    DirectS3AndFilesBound,
    FilesReplay,
    DirectS3AndFilesReplay,
    SharedApproval,
    MigratingBlockApproval,
}

impl PoolFormat {
    pub(crate) fn read(bytes: Option<&[u8]>) -> Result<Self> {
        [
            Self::Base,
            Self::LegacyS3,
            Self::DirectS3,
            Self::FilesBound,
            Self::DirectS3AndFilesBound,
            Self::FilesReplay,
            Self::DirectS3AndFilesReplay,
            Self::SharedApproval,
            Self::MigratingBlockApproval,
        ]
        .into_iter()
        .find(|format| bytes == Some(format.encoded()))
        .ok_or_else(|| Error::Corruption("unsupported or incomplete native pool".into()))
    }

    pub(crate) fn encoded(self) -> &'static [u8] {
        match self {
            Self::Base => b"gamja-native-pool/v1",
            Self::LegacyS3 => b"gamja-native-pool/v2-s3-journal",
            Self::DirectS3 => b"gamja-native-pool/v3-s3-journal",
            Self::FilesBound => b"gamja-native-pool/v4-files-bound",
            Self::DirectS3AndFilesBound => b"gamja-native-pool/v4-s3-files-bound",
            Self::FilesReplay => b"gamja-native-pool/v5-files-replay",
            Self::DirectS3AndFilesReplay => b"gamja-native-pool/v5-s3-files-replay",
            Self::SharedApproval => b"gamja-native-pool/v6-shared-approval",
            Self::MigratingBlockApproval => b"gamja-native-pool/v6-migrating-block-approval",
        }
    }

    pub(crate) fn files_bound(self) -> bool {
        matches!(
            self,
            Self::FilesBound
                | Self::DirectS3AndFilesBound
                | Self::FilesReplay
                | Self::DirectS3AndFilesReplay
        )
    }

    pub(crate) fn files_replay(self) -> bool {
        matches!(self, Self::FilesReplay | Self::DirectS3AndFilesReplay)
    }

    pub(super) fn s3_journal(self) -> Option<bool> {
        match self {
            Self::Base
            | Self::FilesBound
            | Self::FilesReplay
            | Self::SharedApproval
            | Self::MigratingBlockApproval => None,
            Self::LegacyS3 => Some(false),
            Self::DirectS3 | Self::DirectS3AndFilesBound | Self::DirectS3AndFilesReplay => {
                Some(true)
            }
        }
    }

    pub(super) fn direct_s3(files_replay: Option<bool>) -> Self {
        match files_replay {
            None => Self::DirectS3,
            Some(false) => Self::DirectS3AndFilesBound,
            Some(true) => Self::DirectS3AndFilesReplay,
        }
    }

    pub(super) fn bind_files(self) -> Result<Self> {
        match self {
            Self::Base => Ok(Self::FilesBound),
            Self::DirectS3 => Ok(Self::DirectS3AndFilesBound),
            Self::LegacyS3 => Err(Error::InvalidArgument(
                "Files binding requires direct S3 or a Pool without an S3 journal",
            )),
            Self::SharedApproval | Self::MigratingBlockApproval => Err(Error::Conflict(
                "shared approval Pool cannot install a legacy Files journal".into(),
            )),
            Self::FilesBound
            | Self::DirectS3AndFilesBound
            | Self::FilesReplay
            | Self::DirectS3AndFilesReplay => Err(Error::Conflict(
                "Pool already has a Files journal binding".into(),
            )),
        }
    }

    pub(super) fn files_replay_transition(self) -> Result<Option<Self>> {
        match self {
            Self::FilesBound => Ok(Some(Self::FilesReplay)),
            Self::DirectS3AndFilesBound => Ok(Some(Self::DirectS3AndFilesReplay)),
            Self::FilesReplay | Self::DirectS3AndFilesReplay => Ok(None),
            Self::Base
            | Self::LegacyS3
            | Self::DirectS3
            | Self::SharedApproval
            | Self::MigratingBlockApproval => {
                Err(Error::InvalidArgument("Files journal binding is required"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PoolFormat::*;

    #[test]
    fn existing_format_bytes_and_journal_transitions() -> Result<()> {
        let cases: [(PoolFormat, &[u8]); 9] = [
            (Base, b"gamja-native-pool/v1"),
            (LegacyS3, b"gamja-native-pool/v2-s3-journal"),
            (DirectS3, b"gamja-native-pool/v3-s3-journal"),
            (FilesBound, b"gamja-native-pool/v4-files-bound"),
            (
                DirectS3AndFilesBound,
                b"gamja-native-pool/v4-s3-files-bound",
            ),
            (FilesReplay, b"gamja-native-pool/v5-files-replay"),
            (
                DirectS3AndFilesReplay,
                b"gamja-native-pool/v5-s3-files-replay",
            ),
            (SharedApproval, b"gamja-native-pool/v6-shared-approval"),
            (
                MigratingBlockApproval,
                b"gamja-native-pool/v6-migrating-block-approval",
            ),
        ];
        for (format, bytes) in cases {
            assert_eq!(format.encoded(), bytes);
            assert_eq!(PoolFormat::read(Some(bytes))?, format);
        }

        assert_eq!(Base.bind_files()?, FilesBound);
        assert_eq!(DirectS3.bind_files()?, DirectS3AndFilesBound);
        assert!(matches!(
            LegacyS3.bind_files(),
            Err(Error::InvalidArgument(_))
        ));
        for format in [
            FilesBound,
            DirectS3AndFilesBound,
            FilesReplay,
            DirectS3AndFilesReplay,
        ] {
            assert!(matches!(format.bind_files(), Err(Error::Conflict(_))));
        }

        for format in [Base, LegacyS3, DirectS3] {
            assert!(matches!(
                format.files_replay_transition(),
                Err(Error::InvalidArgument(_))
            ));
        }
        assert_eq!(FilesBound.files_replay_transition()?, Some(FilesReplay));
        assert_eq!(
            DirectS3AndFilesBound.files_replay_transition()?,
            Some(DirectS3AndFilesReplay)
        );
        assert_eq!(FilesReplay.files_replay_transition()?, None);
        assert_eq!(DirectS3AndFilesReplay.files_replay_transition()?, None);

        assert_eq!(PoolFormat::direct_s3(None), DirectS3);
        assert_eq!(PoolFormat::direct_s3(Some(false)), DirectS3AndFilesBound);
        assert_eq!(PoolFormat::direct_s3(Some(true)), DirectS3AndFilesReplay);
        Ok(())
    }
}
