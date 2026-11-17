use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn command(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gamja"))
        .arg("native")
        .args(args)
        .output()
        .unwrap()
}
fn success(args: &[&str]) -> Output {
    let result = command(args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}
fn string(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn explicit_images_offline_objects_and_drained_expansion() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("pool.img");
    let second = directory.path().join("second.img");
    let config = directory.path().join("native.toml");
    let body = directory.path().join("body");
    fs::write(&body, b"native CLI payload").unwrap();
    success(&["create-image", string(&image), "268435456"]);
    assert!(
        !command(&["create-image", string(&image), "268435456"])
            .status
            .success()
    );
    let settings = "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\n";
    fs::write(&config, settings).unwrap();
    success(&["put", string(&config), "1", "original", string(&body)]);
    assert_eq!(
        success(&["get", string(&config), "1", "original", "7", "3"]).stdout,
        b"CLI"
    );
    success(&["rename", string(&config), "1", "original", "renamed"]);
    assert!(
        !command(&["head", string(&config), "1", "original"])
            .status
            .success()
    );
    assert!(
        String::from_utf8(success(&["list", string(&config), "1", "ren"]).stdout)
            .unwrap()
            .contains("renamed")
    );
    success(&["join-image", string(&config), string(&second), "268435456"]);
    fs::write(
        &config,
        settings.replace("[\"pool.img\"]", "[\"second.img\",\"pool.img\"]"),
    )
    .unwrap();
    success(&["grow-image", string(&config), "1", "335544320"]);
    success(&["gc-physical", string(&config)]);
    success(&["gc", string(&config)]);
    assert_eq!(
        success(&["get", string(&config), "1", "renamed"]).stdout,
        b"native CLI payload"
    );
    success(&["delete", string(&config), "1", "renamed"]);
    assert!(
        !command(&["get", string(&config), "1", "renamed"])
            .status
            .success()
    );
    // Device initialization requires a separate exact destructive flag; no path is opened here.
    assert!(
        !command(&["format-device", "/must-not-be-opened"])
            .status
            .success()
    );
    assert!(
        !command(&["serve", string(&config), &"g".repeat(128)])
            .status
            .success()
    );
}
