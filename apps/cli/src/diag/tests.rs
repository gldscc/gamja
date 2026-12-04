#![allow(clippy::disallowed_methods)]
use super::bundle::build_diag_bundle;
use super::*;

#[test]
fn redacts_secrets_and_builds_valid_ustar_zst_bundle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("agent.toml");
    fs::write(
        &cfg,
        "token = \"super-secret-abc\"\nurl = \"https://admin:hunter2@ctrl.local:7443\"\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----\n",
    )?;

    let out_bundle = dir.path().join("bundle.tar.zst");
    let summary = build_diag_bundle(
        &ConnectionFlags::default(),
        &out_bundle,
        Some(dir.path()),
        Some(&cfg),
        None,
    )?;
    assert!(summary.redacted);
    assert!(out_bundle.is_file());

    let compressed = File::open(&out_bundle)?;
    let mut dec = zstd::stream::read::Decoder::new(compressed)?;
    let mut tar_bytes = Vec::new();
    std::io::Read::read_to_end(&mut dec, &mut tar_bytes)?;
    assert!(tar_bytes.len().is_multiple_of(512));
    assert_eq!(&tar_bytes[257..263], b"ustar\0");

    let tar_text = String::from_utf8_lossy(&tar_bytes);
    assert!(!tar_text.contains("super-secret-abc"));
    assert!(!tar_text.contains("hunter2"));
    assert!(!tar_text.contains("MIIEvQIBADANBg=="));
    assert!(tar_text.contains("[REDACTED]"));
    Ok(())
}
