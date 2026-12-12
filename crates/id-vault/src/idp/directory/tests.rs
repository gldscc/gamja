use super::*;

fn string_ptr(value: &AttributeValue) -> *const u8 {
    let AttributeValue::S(value) = value else {
        panic!("expected a string payload");
    };
    value.as_ptr()
}

#[tokio::test]
async fn group_create_preserves_populated_group_and_membership() -> Result<()> {
    let h = crate::tests::open_test_vault(Arc::new(crate::crypto::StaticAutoUnseal::from_bytes(
        [21; 32],
    )))
    .await?;
    let dir = &h.svc.dir;
    let table = dir.store.ids.idp_directory;
    let pk = format!("{PK_GROUP_PREFIX}acme#ops");
    let original = GroupRecord {
        tenant: "acme".into(),
        group_name: "ops".into(),
        principal_tags: BTreeMap::from([("team".into(), "ops".into())]),
        created_at_ms: 100,
        updated_at_ms: 200,
        group_id: Some("g-42".into()),
        external_id: Some("external-42".into()),
    };
    dir.store
        .put_json_if_absent(table, &pk, SK_META, &original, |_| {})?;
    let membership = dir.add_group_membership("acme", "alice", "ops", None)?;
    let replacement = BTreeMap::from([("team".into(), "admin".into())]);
    let err = dir
        .create_group("acme", "ops", replacement.clone())
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));
    assert_eq!(crate::http::status_for_error(&err).as_u16(), 409);
    dir.create_group("other", "ops", replacement)?;
    assert_eq!(
        dir.store.get_json::<GroupRecord>(table, &pk, SK_META)?,
        Some(original.clone())
    );
    assert_eq!(
        dir.store.get_json::<GroupMembership>(
            table,
            &format!("{PK_MEMBER_PREFIX}acme#alice"),
            "ops"
        )?,
        Some(membership)
    );
    assert_eq!(
        dir.effective_groups_and_tags("acme", "alice")?,
        (vec!["ops".into()], original.principal_tags)
    );
    Ok(())
}

#[tokio::test]
async fn group_create_concurrent_requests_store_only_the_winner() -> Result<()> {
    let h = crate::tests::open_test_vault(Arc::new(crate::crypto::StaticAutoUnseal::from_bytes(
        [22; 32],
    )))
    .await?;
    let dir = &h.svc.dir;
    let start = std::sync::Barrier::new(2);
    let create = |team: &str| {
        let tags = BTreeMap::from([("team".into(), team.into())]);
        start.wait();
        dir.create_group("acme", "ops", tags)
    };
    let results = std::thread::scope(|scope| {
        let first = scope.spawn(|| create("blue"));
        let second = create("green");
        (first.join().unwrap(), second)
    });
    let winner = match results {
        (Ok(group), Err(Error::Conflict(_))) | (Err(Error::Conflict(_)), Ok(group)) => group,
        other => panic!("expected one create and one conflict, got {other:?}"),
    };
    let pk = format!("{PK_GROUP_PREFIX}acme#ops");
    assert_eq!(
        dir.store
            .get_json::<GroupRecord>(dir.store.ids.idp_directory, &pk, SK_META)?,
        Some(winner)
    );
    Ok(())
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
