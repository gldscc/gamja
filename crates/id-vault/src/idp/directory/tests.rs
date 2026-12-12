use super::*;

fn string_ptr(value: &AttributeValue) -> *const u8 {
    let AttributeValue::S(value) = value else {
        panic!("expected a string payload");
    };
    value.as_ptr()
}

#[test]
fn update_moves_encoded_row_and_previous_payload_into_put() {
    let mut passkeys = vec![
        PasskeyCredential {
            credential_id_b64: "a".repeat(64),
            alg: "ES256".into(),
            pubkey_b64: "b".repeat(128),
            sign_count: 1,
            rp_id: "example.org".into(),
        };
        4096
    ];
    let item = encode_json_item("USER#tenant#id", SK_META, &passkeys, |_| {}).unwrap();
    passkeys[0].sign_count = 0;
    let previous = serde_json::to_string(&passkeys).unwrap();
    let condition = auth::scim::user_row_condition(Some(&previous));
    let row_ptr = string_ptr(&item["payload"]);
    let expected_ptr = string_ptr(&condition.expr_attr_values[":expected_payload"]);

    let action = validated_user_put(TableId(1), item, condition).unwrap();
    let TransactWriteAction::Put {
        table_id,
        item,
        condition: Some(condition),
    } = action
    else {
        panic!("expected a conditional user put");
    };
    assert_eq!(table_id, TableId(1));
    assert_eq!(row_ptr, string_ptr(&item["payload"]));
    assert_eq!(
        expected_ptr,
        string_ptr(&condition.expr_attr_values[":expected_payload"])
    );
}

#[test]
fn create_accepts_platform_limit_and_rejects_one_byte_more() {
    let put = |size: usize| {
        let payload = "x".repeat(size - "payload".len());
        let item = Item::from([("payload".into(), AttributeValue::S(payload))]);
        validated_user_put(TableId(1), item, auth::scim::user_row_condition(None))
    };
    assert!(put(MAX_PLATFORM_ITEM_BYTES).is_ok());
    assert!(matches!(
        put(MAX_PLATFORM_ITEM_BYTES + 1),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn update_rejects_invalid_condition_before_building_action() {
    let item = encode_json_item("USER#tenant#id", SK_META, &"user", |_| {}).unwrap();
    let mut condition = auth::scim::user_row_condition(Some("previous"));
    condition.expression.clear();
    assert!(matches!(
        validated_user_put(TableId(1), item, condition),
        Err(Error::InvalidArgument(_))
    ));
}
