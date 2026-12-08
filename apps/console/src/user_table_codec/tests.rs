use super::{MAX_ENCODED_CURSOR_LEN, decode_cursor, encode_cursor};
use contracts::table::{KeyScalar, MAX_PARTITION_KEY_BYTES, MAX_SORT_KEY_BYTES, TableKey};
use model::{Error, Result};

#[test]
fn cursor_round_trips_maximum_json_escaped_keys() -> Result<()> {
    let pk = KeyScalar::String("\0".repeat(MAX_PARTITION_KEY_BYTES));
    let sk = KeyScalar::String("\0".repeat(MAX_SORT_KEY_BYTES));
    for sk in [None, Some(sk)] {
        let key = TableKey { pk: pk.clone(), sk };
        key.validate()?;
        let cursor = encode_cursor(&key)?;
        if key.sk.is_some() {
            assert_eq!(cursor.len(), MAX_ENCODED_CURSOR_LEN);
        }
        assert_eq!(decode_cursor(&cursor)?, key);
    }
    Ok(())
}

#[test]
fn cursor_round_trips_maximum_binary_keys() -> Result<()> {
    let key = TableKey {
        pk: KeyScalar::Binary(vec![u8::MAX; MAX_PARTITION_KEY_BYTES]),
        sk: Some(KeyScalar::Binary(vec![u8::MAX; MAX_SORT_KEY_BYTES])),
    };
    key.validate()?;
    assert_eq!(decode_cursor(&encode_cursor(&key)?)?, key);
    Ok(())
}

#[test]
fn cursor_preserves_existing_wire_format() -> Result<()> {
    let cursor = "eyJwayI6eyJTdHJpbmciOiJsZWdhY3kifSwic2siOnsiTnVtYmVyIjoiNDIifX0";
    let key = TableKey {
        pk: KeyScalar::String("legacy".into()),
        sk: Some(KeyScalar::Number("42".into())),
    };
    assert_eq!(decode_cursor(cursor)?, key);
    assert_eq!(encode_cursor(&key)?, cursor);
    Ok(())
}

#[test]
fn cursor_rejects_oversized_encodings() {
    let oversized_key = TableKey {
        pk: KeyScalar::String("\0".repeat(MAX_PARTITION_KEY_BYTES + 1)),
        sk: Some(KeyScalar::String("\0".repeat(MAX_SORT_KEY_BYTES))),
    };
    assert!(encode_cursor(&oversized_key).is_err());
    assert!(matches!(
        decode_cursor(&"A".repeat(MAX_ENCODED_CURSOR_LEN + 1)),
        Err(Error::InvalidArgument(msg)) if msg.as_ref() == "cursor exceeds max length"
    ));
}
