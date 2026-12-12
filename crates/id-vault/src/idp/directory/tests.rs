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

use crate::{crypto::StaticAutoUnseal, idp::crypto_auth::verify_password, tests::open_test_vault};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};

const FIRST: &str = "first-test-credential";
const SECOND: &str = "second-test-credential";

async fn submit(svc: &crate::IdVaultService, body: Value, authorized: bool) -> StatusCode {
    let mut headers = HeaderMap::new();
    if authorized {
        headers.insert("x-vault-token", HeaderValue::from_static("adm-tok"));
    }
    let response = svc
        .handle_raw(
            &Method::POST,
            "/v1/idp/clients",
            &headers,
            body.to_string().into(),
            None,
        )
        .await;
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&bytes).unwrap();
    for sensitive in [FIRST, SECOND, "$argon2", "client_secret"] {
        assert!(!text.contains(sensitive));
    }
    status
}

#[tokio::test]
async fn invalid_client_requests_leave_no_registration() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([17; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    let client = json!({"tenant":"test","client_id":"app","confidential":true});
    let mut nested = client.clone();
    nested["client_secret"] = json!(FIRST);
    for body in [
        client.clone(),
        json!({"client":client,"client_secret":null}),
        json!({"client":client,"client_secret":""}),
        json!({"client":client,"client_secret":false}),
        json!({"client":nested}),
        json!({"client":nested,"client_secret":SECOND}),
        json!({"client":client,"client_secret":FIRST,"client_secret_hash":"invalid"}),
        json!({"tenant":"test","client_id":"app","client_secret":FIRST}),
    ] {
        assert_eq!(submit(&h.svc, body, true).await, StatusCode::BAD_REQUEST);
    }
    assert!(h.svc.dir.get_client("test", "app")?.is_none());
    Ok(())
}

#[tokio::test]
async fn metadata_cannot_overwrite_a_concurrent_client_rotation() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([18; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    let svc = &h.svc;
    let mut client =
        json!({"tenant":"test","client_id":"app","confidential":true,"client_secret":FIRST});
    assert_eq!(submit(svc, client.clone(), true).await, StatusCode::OK);
    client.as_object_mut().unwrap().remove("client_secret");
    client["allowed_scopes"] = json!(["openid"]);
    assert_eq!(submit(svc, client.clone(), true).await, StatusCode::OK);
    let rotation = json!({"client":client,"client_secret":SECOND});
    assert!(!submit(svc, rotation.clone(), false).await.is_success());
    assert_eq!(
        submit(svc, json!({"tenant":"test","client_id":"app"}), true).await,
        StatusCode::BAD_REQUEST
    );
    let mut metadata = svc.dir.get_client("test", "app")?.unwrap();
    assert_eq!(metadata.allowed_scopes, ["openid"]);
    let original = metadata.client_secret_hash.take().unwrap();
    assert!(verify_password(&original, FIRST));
    metadata.enabled = false;
    let stale = svc.dir.prepare_client_write(metadata.clone())?;
    assert_eq!(submit(svc, rotation, true).await, StatusCode::OK);
    assert!(matches!(
        svc.dir.commit_client_write(stale, None),
        Err(Error::Conflict(_))
    ));
    assert!(svc.dir.get_client("test", "app")?.unwrap().enabled);
    let response = svc.dir.upsert_client(metadata, None)?;
    assert!(response.client_secret_hash.is_none());
    let stored = svc.dir.get_client("test", "app")?.unwrap();
    assert!(!stored.enabled);
    let current = stored.client_secret_hash.unwrap();
    assert!(verify_password(&current, SECOND));
    assert!(!verify_password(&current, FIRST));
    Ok(())
}
