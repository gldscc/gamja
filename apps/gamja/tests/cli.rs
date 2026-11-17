use std::{
    ffi::OsStr,
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(root: &Path, arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gamja"));
    command.arg(arguments[0]).arg(root);
    command.args(&arguments[1..]);
    command.output().unwrap()
}

fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn put(root: &Path, source: &Path, operation: &str, generation: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gamja"));
    command.args([
        OsStr::new("put"),
        root.as_os_str(),
        OsStr::new("1"),
        OsStr::new(operation),
        OsStr::new("nested/key"),
        source.as_os_str(),
    ]);
    if let Some(generation) = generation {
        command.arg(generation);
    }
    command.output().unwrap()
}

#[test]
fn initializes_streams_reopens_and_preserves_committed_data() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("store");
    let source = directory.path().join("input");
    let bytes: Vec<_> = (0..300_000).map(|i| (i % 251) as u8).collect();
    fs::write(&source, &bytes).unwrap();
    success(run(&root, &["init"]));
    assert!(root.join("metadata.redb").is_file());
    assert!(root.join("blob").is_dir());
    assert!(!run(&root, &["init"]).status.success());
    success(put(&root, &source, "10", None));
    success(put(&root, &source, "10", None));
    assert_eq!(
        success(run(&root, &["get", "1", "nested/key"])).stdout,
        bytes
    );
    assert_eq!(
        success(run(&root, &["get", "1", "nested/key", "65530", "40"])).stdout,
        bytes[65530..65570]
    );
    assert!(
        !run(&root, &["get", "1", "nested/key", "299999", "2"])
            .status
            .success()
    );
    success(run(&root, &["abort", "1", "10"]));
    success(run(&root, &["recover"]));
    assert_eq!(
        success(run(&root, &["get", "1", "nested/key"])).stdout,
        bytes
    );
    fs::write(&source, b"replacement").unwrap();
    assert!(!put(&root, &source, "10", None).status.success());
    assert!(!put(&root, &source, "11", None).status.success());
    assert_eq!(
        success(run(&root, &["get", "1", "nested/key"])).stdout,
        bytes
    );
    success(put(&root, &source, "12", Some("1")));
    assert_eq!(
        success(run(&root, &["get", "1", "nested/key"])).stdout,
        b"replacement"
    );
}

#[test]
fn refuses_old_or_unmarked_layouts() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("store");
    fs::create_dir(&root).unwrap();
    assert!(!run(&root, &["recover"]).status.success());
    fs::write(root.join("format"), b"gamja-store-v1\n").unwrap();
    assert!(!run(&root, &["recover"]).status.success());
}
