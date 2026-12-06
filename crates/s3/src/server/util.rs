//! Pure ID and error helpers shared across S3 protocol modules.

pub(crate) fn internal(_error: impl std::fmt::Display) -> s3s::S3Error {
    s3s::s3_error!(InternalError)
}

pub(crate) fn random_id() -> s3s::S3Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(internal)?;
    Ok(model::hex::encode(&bytes))
}

pub(crate) fn safe_id(id: &str) -> s3s::S3Result<()> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_maps_errors_without_leaking_details() {
        let error = internal("secret internal detail");
        assert_eq!(error.code(), &s3s::S3ErrorCode::InternalError);
        assert!(!error.to_string().contains("secret internal detail"));
        assert!(
            error
                .message()
                .is_none_or(|msg| !msg.contains("secret internal detail"))
        );
    }

    #[test]
    fn random_id_generates_unique_safe_ids() {
        let first = random_id().unwrap();
        let second = random_id().unwrap();
        assert_eq!(first.len(), 32);
        assert_eq!(second.len(), 32);
        assert_ne!(first, second);
        safe_id(&first).unwrap();
        safe_id(&second).unwrap();
    }

    #[test]
    fn safe_id_enforces_exact_32_ascii_hex_digits() {
        safe_id("0123456789abcdef0123456789abcdef").unwrap();
        safe_id("0123456789ABCDEF0123456789ABCDEF").unwrap();
        for invalid in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
            "../0123456789abcdef0123456789abc",
            "0123456789abcdef0123456789abcdé",
        ] {
            let err = safe_id(invalid).unwrap_err();
            assert_eq!(
                err.code(),
                &s3s::S3ErrorCode::NoSuchUpload,
                "expected NoSuchUpload for {invalid:?}"
            );
        }
    }
}
