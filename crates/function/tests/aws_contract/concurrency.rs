use crate::support::*;
use http::Method;
use serde_json::{Value, json};

fn mutations() -> [(Method, &'static str, Value, u16); 3] {
    [
        (Method::PUT, "/fn/code", json!({"ZipFile": zip("v2")}), 200),
        (Method::PUT, "/fn/configuration", json!({"Timeout": 7}), 200),
        (Method::POST, "/fn/versions", json!({}), 201),
    ]
}

#[tokio::test]
async fn lost_races_are_retried_without_leaking_bundles() {
    for (method, path, body, status) in mutations() {
        let h = Harness::new();
        h.create("fn").await;
        h.metadata.0.lock().lose_races = 3;
        h.call(method, &format!("{FUNCTIONS}{path}"), body, status)
            .await;
        assert_eq!(h.metadata.0.lock().lose_races, 0);
        h.assert_exact_blob_ownership();
    }
}

#[tokio::test]
async fn persistent_contention_is_a_conflict_without_leaking_bundles() {
    for (method, path, body, _) in mutations() {
        let h = Harness::new();
        h.create("fn").await;
        h.metadata.0.lock().lose_races = usize::MAX;
        let req = request(method, &format!("{FUNCTIONS}{path}"), body);
        h.expect_error(req, 409, "ResourceConflictException").await;
        h.assert_exact_blob_ownership();
    }
}

#[tokio::test]
async fn client_revisions_are_never_retried() {
    for (method, path, mut body, _) in mutations() {
        let h = Harness::new();
        body["RevisionId"] = h.create("fn").await["RevisionId"].clone();
        h.metadata.0.lock().lose_races = 1;
        let req = request(method, &format!("{FUNCTIONS}{path}"), body);
        h.expect_error(req, 412, "PreconditionFailedException")
            .await;
        h.assert_exact_blob_ownership();
    }
}

#[tokio::test]
async fn ambiguous_commits_never_delete_code_that_may_be_live() {
    let h = Harness::new();
    h.create("fn").await;
    h.metadata.0.lock().ambiguous_code_commit = true;
    let uri = format!("{FUNCTIONS}/fn/code");
    let req = request(Method::PUT, &uri, json!({"ZipFile": zip("v2")}));
    h.expect_error(req, 500, "ServiceException").await;

    let response = h
        .send(request(
            Method::POST,
            &format!("{FUNCTIONS}/fn/invocations"),
            json!({}),
        ))
        .await;
    assert_eq!(response.status, 200);
    assert_eq!(
        h.runtime.calls.lock().pop().unwrap().code_bytes,
        bundle("v2")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_publishes_and_code_updates_keep_exact_ownership() {
    let h = std::sync::Arc::new(Harness::new());
    h.create("fn").await;
    let tasks: Vec<_> = (0..16)
        .map(|i| {
            let h = std::sync::Arc::clone(&h);
            tokio::spawn(async move {
                let (method, path, body) = if i % 2 == 0 {
                    (
                        Method::PUT,
                        "/fn/code",
                        json!({"ZipFile": zip(&i.to_string())}),
                    )
                } else {
                    (Method::POST, "/fn/versions", json!({}))
                };
                let response = h
                    .send(request(method, &format!("{FUNCTIONS}{path}"), body))
                    .await;
                assert!(matches!(response.status.as_u16(), 200 | 201 | 409));
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    h.assert_exact_blob_ownership();
    for version in h.metadata.0.lock().versions.values() {
        let blobs = h.bundles.0.lock();
        let stored = &blobs[&version.code.blob_key];
        assert_eq!(stored.len() as u64, version.code.code_size);
    }
    h.call(Method::DELETE, &format!("{FUNCTIONS}/fn"), Value::Null, 204)
        .await;
    assert!(h.bundles.0.lock().is_empty());
}

#[tokio::test]
async fn a_disconnected_client_cannot_split_a_mutation() {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    let h = Harness::new();
    {
        // Poll once, as a gateway would, then drop the request future.
        let mut pending =
            Box::pin(h.send(request(Method::POST, FUNCTIONS, create_body("fn", "v1"))));
        let first = pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(first.is_pending());
    }
    while h.metadata.0.lock().functions.is_empty() {
        tokio::task::yield_now().await;
    }
    h.assert_exact_blob_ownership();
}
