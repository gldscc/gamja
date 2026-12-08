use super::annotate_drained_replace_error;
use model::Error;
use std::path::Path;

#[test]
fn ambiguous_post_drain_replace_error_names_old_and_new_paths_and_config_update() {
    let old_path = Path::new("/var/lib/gamja/data1.img");
    let new_path = Path::new("/var/lib/gamja/data1-replacement.img");

    let unknown = annotate_drained_replace_error(
        Error::OutcomeUnknown("commit ack lost".into()),
        false,
        old_path,
        new_path,
    );
    assert!(matches!(unknown, Error::OutcomeUnknown(_)));
    let unknown_msg = unknown.to_string();
    assert!(
        unknown_msg.contains("devices / GAMJA_DEVICES")
            && unknown_msg.contains(&format!("old {}", old_path.display()))
            && unknown_msg.contains(&format!("replacement {}", new_path.display()))
            && unknown_msg.contains(&format!(
                "replace {} with {} before restarting",
                old_path.display(),
                new_path.display()
            )),
        "ambiguous OutcomeUnknown error must include actionable backing-path guidance, got: {unknown_msg}"
    );

    let fenced = annotate_drained_replace_error(
        Error::Conflict("storage store is fenced".into()),
        true,
        old_path,
        new_path,
    );
    assert!(matches!(fenced, Error::Conflict(_)));
    let fenced_msg = fenced.to_string();
    assert!(
        fenced_msg.contains("devices / GAMJA_DEVICES")
            && fenced_msg.contains(&format!("old {}", old_path.display()))
            && fenced_msg.contains(&format!("replacement {}", new_path.display()))
            && fenced_msg.contains(&format!(
                "replace {} with {} before restarting",
                old_path.display(),
                new_path.display()
            )),
        "fenced post-drain error must include actionable backing-path guidance, got: {fenced_msg}"
    );
}

#[test]
fn non_ambiguous_drained_replace_error_preserves_retry_guidance() {
    let old_path = Path::new("/var/lib/gamja/data1.img");
    let new_path = Path::new("/var/lib/gamja/too-small.img");

    let err = annotate_drained_replace_error(
        Error::InvalidArgument("target smaller than source".into()),
        false,
        old_path,
        new_path,
    );
    assert!(matches!(err, Error::InvalidArgument(_)));
    let msg = err.to_string();
    assert!(
        msg.contains("Draining")
            && msg.contains("drained backing store")
            && msg.contains("retry replacement"),
        "retryable drained error should preserve retry guidance, got: {msg}"
    );
}
