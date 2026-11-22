use super::*;

const VOLUME: &str = "12121212121212121212121212121212";
const WRITER: &str = "34343434343434343434343434343434";

fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

#[test]
fn plaintext_block_endpoint_requires_loopback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block.toml");
    let config = format!(
        "devices = [\"unused.img\"]\nshard = 7\n[rpc]\nbind = \"0.0.0.0:7000\"\ntoken_file = \"token\"\n[rpc.security]\nmode = \"loopback\"\nwriter = \"{WRITER}\""
    );
    std::fs::write(&path, &config)?;
    assert!(Config::read(&path).is_err());
    std::fs::write(&path, config.replace("0.0.0.0", "127.0.0.1"))?;
    assert_eq!(Config::read(&path)?.shard, 7);
    Ok(())
}

#[test]
fn offline_block_provisioning_never_creates_a_device_or_reuses_a_revoked_grant() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("block.img");
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        format!("devices = [{:?}]\nshard = 7", image.to_str().unwrap()),
    )?;
    let config = path.to_str().unwrap();
    let create = args(&["create-volume", config, VOLUME, "1", "8192"]);
    assert!(run(&create).is_err());
    assert!(!image.exists());
    drop(pool::Pool::create_image(
        &image,
        128 << 20,
        volume::Limits::default(),
    )?);
    run(&create)?;
    let attach = args(&["attach", config, VOLUME, "1", "1", WRITER]);
    run(&attach)?;
    run(&args(&["detach", config, VOLUME, "1", "1", WRITER]))?;
    assert!(run(&attach).is_err());
    run(&args(&["attach", config, VOLUME, "1", "2", WRITER]))?;
    Ok(())
}
