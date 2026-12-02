use contracts::headers::amz;
use s3s::S3Result;

pub(crate) fn extract(headers: &http::HeaderMap, uri: &http::Uri) -> S3Result<Option<String>> {
    let values = headers.get_all(amz::SECURITY_TOKEN);
    let mut values = values.iter();
    let header = values
        .next()
        .map(|value| {
            value
                .to_str()
                .map(str::to_owned)
                .map_err(|_| s3s::s3_error!(InvalidToken))
        })
        .transpose()?;
    if values.next().is_some() {
        return Err(s3s::s3_error!(
            InvalidToken,
            "Duplicate session token headers"
        ));
    }
    let mut query_token = None;
    if let Some(query) = uri.query() {
        if query.len() > 16 * 1024 {
            return Err(s3s::s3_error!(InvalidRequest));
        }
        for (index, field) in query.split('&').enumerate() {
            if index >= 128 {
                return Err(s3s::s3_error!(InvalidRequest));
            }
            let (name, value) = field.split_once('=').unwrap_or((field, ""));
            let name = decode(name)?;
            if name.eq_ignore_ascii_case(amz::SECURITY_TOKEN) {
                if query_token.is_some() {
                    return Err(s3s::s3_error!(
                        InvalidToken,
                        "Duplicate session token query parameters"
                    ));
                }
                query_token = Some(decode(value)?);
            }
        }
    }
    if let (Some(header), Some(query)) = (&header, &query_token)
        && !constant_time_eq::constant_time_eq(header.as_bytes(), query.as_bytes())
    {
        return Err(s3s::s3_error!(
            InvalidToken,
            "Header and query session tokens disagree"
        ));
    }
    let token = header.or(query_token);
    if token
        .as_ref()
        .is_some_and(|token| token.is_empty() || token.len() > 4096)
    {
        return Err(s3s::s3_error!(InvalidToken));
    }
    Ok(token)
}
fn decode(value: &str) -> S3Result<String> {
    let mut output = Vec::with_capacity(value.len().min(4096));
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = bytes
                .get(index + 1..index + 3)
                .ok_or_else(|| s3s::s3_error!(InvalidToken))?;
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or_else(|| s3s::s3_error!(InvalidToken))?;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or_else(|| s3s::s3_error!(InvalidToken))?;
            output.push((high * 16 + low) as u8);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
        if output.len() > 4096 {
            return Err(s3s::s3_error!(InvalidToken));
        }
    }
    String::from_utf8(output).map_err(|_| s3s::s3_error!(InvalidToken))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicate_and_conflicting_tokens_and_decodes_presigned_token() {
        let mut h = http::HeaderMap::new();
        h.append(amz::SECURITY_TOKEN, "same".parse().unwrap());
        h.append(amz::SECURITY_TOKEN, "same".parse().unwrap());
        assert!(extract(&h, &"/".parse().unwrap()).is_err());
        h.insert(amz::SECURITY_TOKEN, "one".parse().unwrap());
        assert!(extract(&h, &"/?X-Amz-Security-Token=two".parse().unwrap()).is_err());
        h.clear();
        for bad in [
            "/?X-Amz-Security-Token=one&x-amz-security-token=one",
            "/?X-Amz-Security-Token=%zz",
        ] {
            assert!(extract(&h, &bad.parse().unwrap()).is_err());
        }
        assert_eq!(
            extract(&h, &"/?X-Amz-Security-Token=tok%2B%2F%3D".parse().unwrap())
                .unwrap()
                .as_deref(),
            Some("tok+/=")
        );
    }
}
