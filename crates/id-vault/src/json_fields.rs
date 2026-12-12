use model::{Error, Result};
use serde_json::Value;

pub(crate) fn req_str<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing field: {field}").into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preserves_nonempty_strings_verbatim() {
        for value in ["x", " ", "  키  "] {
            let body = json!({"KeyId": value});
            assert_eq!(req_str(&body, "KeyId").unwrap(), value);
        }
    }

    #[test]
    fn missing_empty_and_non_string_fields_share_the_same_error() {
        for body in [
            json!({}),
            json!({"SecretId": ""}),
            json!({"SecretId": null}),
            json!({"SecretId": 1}),
            json!({"SecretId": false}),
            json!({"SecretId": []}),
            json!({"SecretId": {}}),
            json!(null),
        ] {
            assert!(matches!(
                req_str(&body, "SecretId"),
                Err(Error::InvalidArgument(message)) if message == "missing field: SecretId"
            ));
        }
    }
}
