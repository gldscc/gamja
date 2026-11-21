use model::{Error, Result};
use std::{fs::File, io::Read, net::SocketAddr, path::Path};
use transport::ServerConfig;
use zeroize::Zeroizing;

pub(crate) fn settings(bind: SocketAddr, token_file: &Path) -> Result<ServerConfig> {
    const MAX_TOKEN_BYTES: usize = 1026;
    let mut token = Zeroizing::new(Vec::new());
    File::open(token_file)?
        .take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut token)?;
    if token.len() > MAX_TOKEN_BYTES {
        return Err(Error::InvalidArgument("block RPC token file exceeds bound"));
    }
    let token = std::str::from_utf8(&token)
        .map_err(|_| Error::InvalidArgument("block RPC token must be UTF-8"))?;
    let token = token
        .strip_suffix("\r\n")
        .or_else(|| token.strip_suffix('\n'))
        .unwrap_or(token);
    let mut config = ServerConfig::loopback(bind.port(), token);
    config.bind = bind;
    config.max_stream_bytes = contracts::block::MAX_BLOCK_IO_BYTES as u64;
    Ok(config)
}

pub(crate) fn identity(text: &str) -> Result<[u8; 16]> {
    if text.len() != 32 || !text.is_ascii() {
        return Err(Error::InvalidArgument(
            "block identity must be 32 hex characters",
        ));
    }
    let mut result = [0; 16];
    for (byte, index) in result.iter_mut().zip((0..32).step_by(2)) {
        *byte = u8::from_str_radix(&text[index..index + 2], 16)
            .map_err(|_| Error::InvalidArgument("invalid block identity hex"))?;
    }
    if result == [0; 16] {
        return Err(Error::InvalidArgument("block identity must be nonzero"));
    }
    Ok(result)
}
