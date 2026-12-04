use model::{Error, Result, encoding, hex};

pub fn decode(raw: &str) -> Result<String> {
    if raw.len() > 16 * 1024 || !raw.starts_with('/') {
        return Err(Error::InvalidArgument("invalid DAV path".into()));
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err(Error::InvalidArgument("invalid percent encoding".into()));
            };
            let (Some(hi), Some(lo)) = (hex::nibble(hi), hex::nibble(lo)) else {
                return Err(Error::InvalidArgument("invalid percent encoding".into()));
            };
            if matches!((hi << 4) | lo, b'/' | b'\\' | 0) {
                return Err(Error::InvalidArgument(
                    "encoded DAV separators are forbidden".into(),
                ));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    let value = encoding::percent_decode_utf8(raw)?;
    let value = value.trim_end_matches('/');
    if value.split('/').skip(1).count() > 66 {
        return Err(Error::InvalidArgument(
            "DAV path depth exceeds64 components".into(),
        ));
    }
    if value.chars().any(char::is_control)
        || value.contains('\\')
        || value.contains('\0')
        || value
            .split('/')
            .skip(1)
            .any(|s| s.is_empty() || s == "." || s == ".." || s.len() > 255)
    {
        return Err(Error::InvalidArgument("invalid DAV component".into()));
    }
    Ok(value.into())
}

pub fn url(path: &str) -> String {
    format!(
        "/{}",
        path.split('/')
            .filter(|s| !s.is_empty())
            .map(|s| encoding::uri_encode(s.as_bytes()))
            .collect::<Vec<_>>()
            .join("/")
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confines_paths_without_double_decoding() {
        for p in [
            "/dav/x/../a",
            "/dav/x/%2e%2e/a",
            "/dav/x/%2fetc",
            "/dav/x/%5ca",
            "/dav/x/a//b",
            "/dav/x/%",
            "/dav/x/%00",
        ] {
            assert!(decode(p).is_err(), "{p}");
        }
        assert_eq!(decode("/dav/x/a%20b/").unwrap(), "/dav/x/a b");
        assert_eq!(decode("/dav/x/%252e%252e").unwrap(), "/dav/x/%2e%2e");
    }
}
