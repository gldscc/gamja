use crate::support::{client::*, *};
use contracts::registry::Registry;
#[tokio::test]
async fn console_metadata_and_deletion_share_the_real_distribution_state() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("pool"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let console = server.gateway.console();
    console.create_repository("tenant/a").unwrap();
    console.create_repository("tenant/b").unwrap();
    console.create_repository("private").unwrap();
    let first = console.repositories("tenant/", None, 1).unwrap();
    assert_eq!(first.items, vec!["tenant/a"]);
    let last = console
        .repositories("tenant/", first.next_cursor.as_deref(), 1)
        .unwrap();
    assert_eq!(last.items, vec!["tenant/b"]);
    assert!(last.next_cursor.is_none());
    let config = br#"{"architecture":"amd64","os":"linux","created":"2026-11-14T00:00:00Z"}"#;
    let config_digest = blob(server.address, "tenant/a", config).await;
    let layer = blob(server.address, "tenant/a", b"layer-one").await;
    let first_manifest = manifest(&config_digest, config.len(), &layer, 9, None);
    let digest1 = digest(&first_manifest);
    assert_eq!(
        put_manifest(server.address, "tenant/a", "latest", &first_manifest)
            .await
            .status,
        201
    );
    let tags = console.images("tenant/a", false, None, 20).unwrap();
    assert_eq!(tags.items.len(), 1);
    let revision = tags.items[0].revision.clone();
    let details = console.manifest("tenant/a", "latest").unwrap();
    assert_eq!(details.image.digest, digest1);
    assert_eq!(details.image_bytes, Some(config.len() as u64 + 9));
    assert_eq!(details.platforms[0].os, "linux");
    assert_eq!(details.platforms[0].architecture, "amd64");
    assert_eq!(details.manifest_preview.as_bytes(), first_manifest);
    let layer2 = blob(server.address, "tenant/a", b"layer-two").await;
    let second_manifest = manifest(&config_digest, config.len(), &layer2, 9, None);
    let digest2 = digest(&second_manifest);
    assert_eq!(
        put_manifest(server.address, "tenant/a", "latest", &second_manifest)
            .await
            .status,
        201
    );
    assert!(matches!(
        console.delete("tenant/a", "latest", &revision),
        Err(model::Error::Conflict(_))
    ));
    let current = console.images("tenant/a", false, None, 20).unwrap();
    assert_eq!(current.items[0].digest, digest2);
    console
        .delete("tenant/a", "latest", &current.items[0].revision)
        .unwrap();
    assert!(
        console
            .images("tenant/a", false, None, 20)
            .unwrap()
            .items
            .is_empty()
    );
    let records = console.images("tenant/a", true, None, 20).unwrap();
    assert_eq!(records.items.len(), 2);
    let image = records
        .items
        .into_iter()
        .find(|i| i.digest == digest2)
        .unwrap();
    console
        .delete("tenant/a", &image.reference, &image.revision)
        .unwrap();
    assert_eq!(
        call(
            server.address,
            "GET",
            &format!("/v2/tenant/a/manifests/{digest2}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    assert_eq!(
        put_manifest(server.address, "tenant/a", "latest", &second_manifest)
            .await
            .status,
        201
    );
    assert!(matches!(
        console.delete("tenant/a", &image.reference, &image.revision),
        Err(model::Error::Conflict(_))
    ));
    server.stop().await;
    assert!(matches!(
        console.repositories("", None, 20),
        Err(model::Error::NotFound)
    ));
}
