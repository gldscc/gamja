use super::*;

const WRITER: &str = "34343434343434343434343434343434";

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
