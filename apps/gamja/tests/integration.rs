//! Slim `gamja` operator CLI & Full Multi-Process MSA E2E test binary (single integration target).

#[path = "integration/msa_e2e.rs"]
mod msa_e2e;

use std::process::Command;

#[test]
fn native_serve_and_block_serve_are_hard_cut_removed() {
    let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["native", "serve"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hard-cut removed") && stderr.contains("gamja-agent"),
        "unexpected stderr: {stderr}"
    );

    let out_blk = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["native", "block", "serve", "nonexistent.toml"])
        .output()
        .unwrap();
    assert!(!out_blk.status.success());
    let stderr_blk = String::from_utf8_lossy(&out_blk.stderr);
    assert!(
        stderr_blk.contains("hard-cut removed") && stderr_blk.contains("gamja-agent"),
        "unexpected stderr: {stderr_blk}"
    );

    let out_chk = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["native", "check-config"])
        .output()
        .unwrap();
    assert!(!out_chk.status.success());
    let stderr_chk = String::from_utf8_lossy(&out_chk.stderr);
    assert!(
        stderr_chk.contains("hard-cut removed") && stderr_chk.contains("gamja-agent"),
        "unexpected stderr: {stderr_chk}"
    );
}

#[test]
fn slim_cli_offline_storage_and_topology_commands_work() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let img2 = dir.path().join("pool2.img");
    let cfg = dir.path().join("storage.toml");

    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "gamja {args:?} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    run(&[
        "storage",
        "create-image",
        img.to_str().unwrap(),
        "268435456",
    ]);
    std::fs::write(&cfg, format!("devices = [{:?}]\n", img.to_str().unwrap())).unwrap();

    let info = run(&["storage", "info", cfg.to_str().unwrap()]);
    assert!(info.contains("kernel_backing_devices="));

    let dev_json: serde_json::Value =
        serde_json::from_str(&run(&["storage", "inspect-devices", cfg.to_str().unwrap()])).unwrap();
    assert!(dev_json["pool_id"].is_string());
    assert_eq!(dev_json["candidates"][0]["state"], "matching_member");

    let stripes_json: serde_json::Value =
        serde_json::from_str(&run(&["storage", "inspect-stripes", cfg.to_str().unwrap()])).unwrap();
    assert_eq!(stripes_json["stripe_count"], 0);

    run(&["storage", "gc-offline", cfg.to_str().unwrap()]);
    run(&["storage", "gc-physical", cfg.to_str().unwrap()]);
    let joined = run(&[
        "storage",
        "join-image",
        cfg.to_str().unwrap(),
        img2.to_str().unwrap(),
        "33554432",
    ]);
    assert!(joined.contains("device="));
}
