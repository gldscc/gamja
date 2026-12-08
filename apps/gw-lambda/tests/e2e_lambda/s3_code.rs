use crate::support::{
    FUNCTIONS, Fixture, PassRole, ROLE, assert_status, json_body, spawn_chunked_oversized_s3,
    spawn_oversized_content_length_s3, zip_bytes,
};
use function::aws::{validation::MAX_ZIP_BYTES, wire::X_AMZN_ERROR_TYPE};
use http::{Method, StatusCode};
use serde_json::json;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn s3_code_requires_caller_get_object_permission_before_any_bundle_write() {
    // Execution role HAS s3:GetObject on allowed-bucket/*, but the caller does NOT.
    let fixture = Fixture::start(PassRole::Lambda).await;
    fixture
        .put_s3_plaintext(
            "allowed-bucket",
            "fn.zip",
            zip_bytes(&[("index.js", "exports.handler = () => 'ok';")]),
        )
        .await;

    let response = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "denied-s3",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "allowed-bucket", "S3Key": "fn.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&response, StatusCode::FORBIDDEN);
    assert_eq!(response.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    assert_eq!(
        fixture.s3_get_count(),
        0,
        "denied caller must not trigger any S3 fetch"
    );
    fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_rejects_cross_namespace_bucket_access_with_403() {
    let boundary = json!({
        "Version": "2012-10-17",
        "Statement": [
            { "Effect": "Allow", "Action": "lambda:*", "Resource": "*" },
            { "Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:gamja:iam::team-a:role/*" },
            { "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::team-a-*/*" },
        ],
    });
    let fixture = Fixture::start_in_namespace("team-a", boundary, &["arn:aws:s3:::*/*"]).await;
    fixture
        .put_s3_plaintext(
            "team-b-bucket",
            "fn.zip",
            zip_bytes(&[("index.js", "exports.handler = () => 'secret';")]),
        )
        .await;

    let response = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "cross-ns",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": "arn:gamja:iam::team-a:role/lambda-exec",
                "Code": { "S3Bucket": "team-b-bucket", "S3Key": "fn.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&response, StatusCode::FORBIDDEN);
    assert_eq!(response.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    assert_eq!(fixture.s3_get_count(), 0);
    fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_plaintext_and_sse_kms_create_update_invoke_and_snapshot_isolation() {
    let fixture =
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/*"]).await;

    let v1_zip = zip_bytes(&[(
        "index.js",
        "exports.handler = e => ({ mode: 'plaintext', version: 1, input: e.v });",
    )]);
    let kms_zip = zip_bytes(&[(
        "index.js",
        "exports.handler = e => ({ mode: 'sse-kms', version: 2, input: e.v });",
    )]);
    let overwritten_zip = zip_bytes(&[(
        "index.js",
        "exports.handler = () => ({ mode: 'overwritten' });",
    )]);

    // Use a key containing spaces and '+' to verify per-segment URL encoding + SigV4 signing.
    let plain_key = "releases/v1/my fn+1.zip";
    let kms_key = "releases/v2/encrypted.zip";
    fixture
        .put_s3_plaintext("deploy-bucket", plain_key, v1_zip)
        .await;
    fixture
        .put_s3_sse_kms("deploy-bucket", kms_key, kms_zip)
        .await;

    // 1. CreateFunction from plaintext S3 object (with S3ObjectVersion: "null").
    let resp = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "s3-fn",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": {
                    "S3Bucket": "deploy-bucket",
                    "S3Key": plain_key,
                    "S3ObjectVersion": "null",
                },
                "Publish": true,
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::CREATED);
    assert_eq!(json_body(&resp)["Version"], "1");

    // 2. Overwrite and then delete the source S3 object; deployed snapshot must be unaffected.
    fixture
        .put_s3_plaintext("deploy-bucket", plain_key, overwritten_zip)
        .await;
    let invoke_latest = format!("{FUNCTIONS}/s3-fn/invocations");
    let invoke_v1 = format!("{FUNCTIONS}/s3-fn/invocations?Qualifier=1");
    let resp = fixture
        .request(Method::POST, &invoke_latest, Some(json!({"v": 7})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "plaintext", "version": 1, "input": 7})
    );

    fixture.delete_s3_object("deploy-bucket", plain_key).await;
    let resp = fixture
        .request(Method::POST, &invoke_v1, Some(json!({"v": 8})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "plaintext", "version": 1, "input": 8})
    );

    // 3. UpdateFunctionCode from SSE-KMS encrypted S3 object, then delete source S3 object.
    let resp = fixture
        .request(
            Method::PUT,
            &format!("{FUNCTIONS}/s3-fn/code"),
            Some(json!({
                "S3Bucket": "deploy-bucket",
                "S3Key": kms_key,
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::OK);
    fixture.delete_s3_object("deploy-bucket", kms_key).await;

    // $LATEST runs the decrypted SSE-KMS code; version 1 still runs the v1 snapshot.
    let resp = fixture
        .request(Method::POST, &invoke_latest, Some(json!({"v": 9})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "sse-kms", "version": 2, "input": 9})
    );
    let resp = fixture
        .request(Method::POST, &invoke_v1, Some(json!({"v": 10})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "plaintext", "version": 1, "input": 10})
    );

    // 4. CreateFunction directly from SSE-KMS object also executes identically.
    let direct_kms_zip = zip_bytes(&[("index.js", "exports.handler = () => 'direct-kms';")]);
    fixture
        .put_s3_sse_kms("deploy-bucket", "direct.zip", direct_kms_zip)
        .await;
    let resp = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "kms-direct",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "direct.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::CREATED);
    let resp = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/kms-direct/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(json_body(&resp), json!("direct-kms"));

    // 5. Deleting both functions leaves exact zero residual rows and blobs.
    for name in ["s3-fn", "kms-direct"] {
        let resp = fixture
            .request(Method::DELETE, &format!("{FUNCTIONS}/{name}"), None, &[])
            .await;
        assert_status(&resp, StatusCode::NO_CONTENT);
    }
    fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_aborts_oversized_objects_with_413_and_maps_missing_to_400() {
    let fixture =
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/*"]).await;

    // Missing S3 object maps to 400 InvalidParameterValueException.
    let resp = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "missing-s3",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "does-not-exist.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers[X_AMZN_ERROR_TYPE],
        "InvalidParameterValueException"
    );

    // Content-Length > 50 MiB aborts immediately with 413 RequestTooLargeException.
    let (cl_origin, cl_task) = spawn_oversized_content_length_s3(MAX_ZIP_BYTES as u64 + 1).await;
    let cl_fixture =
        Fixture::start_with_custom_s3_endpoint(&["arn:aws:s3:::deploy-bucket/*"], cl_origin).await;
    let resp = cl_fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "huge-header",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "huge-header.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "RequestTooLargeException");
    cl_task.abort();
    cl_fixture.assert_no_lambda_rows_or_blobs();

    // Chunked stream > 50 MiB (128 MiB total in 1 MiB chunks) aborts during streaming with 413.
    let total_stream_bytes = 128 * 1024 * 1024;
    let (chunked_origin, streamed, chunked_task) =
        spawn_chunked_oversized_s3(total_stream_bytes, 1024 * 1024).await;
    let chunked_fixture =
        Fixture::start_with_custom_s3_endpoint(&["arn:aws:s3:::deploy-bucket/*"], chunked_origin)
            .await;
    let resp = chunked_fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "huge-chunked",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "huge-chunked.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "RequestTooLargeException");
    chunked_task.abort();
    let written = streamed.load(Ordering::Relaxed);
    assert!(
        written < total_stream_bytes,
        "stream must abort well before sending the full 128 MiB payload (streamed {written})"
    );
    fixture.assert_no_lambda_rows_or_blobs();
    chunked_fixture.assert_no_lambda_rows_or_blobs();
}
