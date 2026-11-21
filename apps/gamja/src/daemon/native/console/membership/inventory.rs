//! Read-only classification of explicitly configured paths.
use dashboard::model::CandidateState;
use model::{Error, Result};
use std::path::Path;
use volume::{
    device::{DeviceProbe, inspect_device},
    format::transition::Phase,
};

pub(crate) fn classify(
    path: &Path,
    group: Option<[u8; 16]>,
    matching_member: impl FnOnce(u32, [u8; 16]) -> bool,
) -> CandidateState {
    use CandidateState as State;
    match inspect_device(path) {
        Ok(DeviceProbe::Missing) => State::NewImagePath,
        Ok(DeviceProbe::Header(header)) => {
            if group.is_some_and(|id| id != header.group) {
                State::ForeignPool
            } else if matching_member(header.id, header.uuid) {
                State::MatchingMember
            } else {
                State::InactiveMember
            }
        }
        Ok(DeviceProbe::Transition(Phase::RetiredSource)) => State::Retired,
        Ok(DeviceProbe::Transition(_)) => State::PendingTransfer,
        Ok(DeviceProbe::Nonblank) => State::Nonblank,
        Ok(DeviceProbe::Unverified { raw: true }) => State::UnverifiedDevice,
        Ok(DeviceProbe::Unverified { raw: false }) => State::UnverifiedImage,
        Ok(DeviceProbe::Unsupported) | Err(_) => State::Unavailable,
    }
}

pub(crate) fn require_target(path: &Path, image: bool, replace: bool) -> Result<()> {
    use CandidateState as State;
    let state = classify(path, None, |_, _| false);
    let allowed = match state {
        State::NewImagePath => image,
        State::UnverifiedDevice => !image,
        State::UnverifiedImage => image && replace,
        State::PendingTransfer => replace,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(Error::Conflict(
            "candidate is not a verified member-addition or replacement target".into(),
        ))
    }
}

/// List whole hardware-backed Linux devices without opening any unapproved media.
pub(crate) fn discover<'a>(known: impl Iterator<Item = &'a Path>) -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let known: std::collections::BTreeSet<_> = known
            .map(|path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf()))
            .collect();
        let Ok(devices) = std::fs::read_dir("/sys/block") else {
            return Vec::new();
        };
        let mut paths: Vec<_> = devices
            .flatten()
            .filter(|entry| entry.path().join("device").exists())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| {
                name.len() <= 249
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
            .map(|name| format!("/dev/{name}"))
            .filter(|path| !known.contains(Path::new(path)))
            .take(32)
            .collect();
        paths.sort_unstable();
        paths
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = known;
        Vec::new()
    }
}
