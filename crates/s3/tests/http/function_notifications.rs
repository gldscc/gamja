use super::*;
use async_trait::async_trait;
use s3::notification::{
    BucketNotificationConfig, FunctionEventDispatcher, NotificationConfigStore, NotificationFuture,
    SqsEventDispatcher,
};
use serde_json::Value;
use std::{collections::HashSet, pin::Pin};

#[derive(Default)]
struct MemNotifStore(parking_lot::Mutex<BTreeMap<String, BucketNotificationConfig>>);

impl NotificationConfigStore for MemNotifStore {
    fn get_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
    ) -> NotificationFuture<'a, Option<BucketNotificationConfig>> {
        let val = self.0.lock().get(bucket).cloned();
        Box::pin(async move { Ok(val) })
    }
    fn put_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
        cfg: &'a BucketNotificationConfig,
    ) -> NotificationFuture<'a, ()> {
        self.0.lock().insert(bucket.to_owned(), cfg.clone());
        Box::pin(async move { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingSqs(parking_lot::Mutex<Vec<(String, String, String)>>);

impl SqsEventDispatcher for RecordingSqs {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.0.lock().push((queue_arn, bucket, body_json));
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingFunctionDispatcher {
    allowed_pairs: parking_lot::Mutex<HashSet<(String, String)>>,
    events: parking_lot::Mutex<Vec<(String, String, String, String)>>,
}

#[async_trait]
impl FunctionEventDispatcher for RecordingFunctionDispatcher {
    async fn dispatch_s3_event(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        payload_json: String,
    ) -> std::result::Result<(), String> {
        self.events.lock().push((
            function_arn.to_owned(),
            source_bucket_arn.to_owned(),
            source_namespace.to_owned(),
            payload_json,
        ));
        Ok(())
    }

    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        _source_namespace: &str,
    ) -> std::result::Result<(), String> {
        if self
            .allowed_pairs
            .lock()
            .contains(&(function_arn.to_owned(), source_bucket_arn.to_owned()))
        {
            Ok(())
        } else {
            Err("permission denied".to_owned())
        }
    }
}

fn notification_xml(fn_arn: &str, queue_arn: Option<&str>) -> Vec<u8> {
    let queue_block = queue_arn
        .map(|q| {
            format!(
                "<QueueConfiguration>\
                 <Id>sqs-trigger</Id>\
                 <Queue>{q}</Queue>\
                 <Event>s3:ObjectCreated:Put</Event>\
                 </QueueConfiguration>"
            )
        })
        .unwrap_or_default();
    format!(
        "<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <CloudFunctionConfiguration>\
           <Id>fn-trigger</Id>\
           <CloudFunction>{fn_arn}</CloudFunction>\
           <Event>s3:ObjectCreated:*</Event>\
           <Event>s3:ObjectRemoved:Delete</Event>\
           <Filter><S3Key>\
             <FilterRule><Name>prefix</Name><Value>in/</Value></FilterRule>\
             <FilterRule><Name>suffix</Name><Value>.jpg</Value></FilterRule>\
           </S3Key></Filter>\
         </CloudFunctionConfiguration>\
         {queue_block}\
         </NotificationConfiguration>"
    )
    .into_bytes()
}

#[tokio::test]
async fn put_bucket_notification_validates_function_permission_over_http() {
    let fn_arn = "arn:aws:lambda:us-east-1:root:function:thumb";
    let sqs = Arc::new(RecordingSqs::default());
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.notification_sink = Some(Arc::clone(&sqs) as Arc<dyn SqsEventDispatcher>);
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    // Without permission -> 400 InvalidArgument.
    let xml = notification_xml(fn_arn, None);
    let denied = srv
        .call("PUT", "/test-bucket?notification", &xml, &[])
        .await;
    assert_eq!(denied.status, 400);
    assert!(
        String::from_utf8_lossy(&denied.body)
            .contains("Unable to validate the following destination configurations")
    );

    // Grant permission -> 200 OK and round-trips via GET ?notification.
    fn_disp
        .allowed_pairs
        .lock()
        .insert((fn_arn.to_owned(), "arn:aws:s3:::test-bucket".to_owned()));
    let xml_both = notification_xml(fn_arn, Some("arn:aws:sqs:us-east-1:root:events"));
    let ok = srv
        .call("PUT", "/test-bucket?notification", &xml_both, &[])
        .await;
    assert_eq!(ok.status, 200);

    let got = srv.get("/test-bucket?notification").await;
    assert_eq!(got.status, 200);
    let body_str = String::from_utf8_lossy(&got.body);
    assert!(body_str.contains(fn_arn));
    assert!(body_str.contains("arn:aws:sqs:us-east-1:root:events"));

    srv.stop().await;
}

#[tokio::test]
async fn all_five_commit_hooks_invoke_function_with_v21_json_and_preserve_sqs() {
    let fn_arn = "arn:aws:lambda:us-east-1:root:function:thumb";
    let sqs = Arc::new(RecordingSqs::default());
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    fn_disp
        .allowed_pairs
        .lock()
        .insert((fn_arn.to_owned(), "arn:aws:s3:::test-bucket".to_owned()));
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.notification_sink = Some(Arc::clone(&sqs) as Arc<dyn SqsEventDispatcher>);
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    let xml = notification_xml(fn_arn, Some("arn:aws:sqs:us-east-1:root:events"));
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &xml, &[]).await,
        200
    );

    // 1. PutObject (matching key) -> triggers both Function and SQS.
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/a.jpg", b"hello", &[]).await,
        200
    );
    // Non-matching key -> triggers SQS (no filter) but NOT Function.
    assert_eq!(
        srv.st("PUT", "/test-bucket/other/b.png", b"skip", &[])
            .await,
        200
    );

    // 2. CopyObject (matching destination key).
    assert_eq!(
        srv.st(
            "PUT",
            "/test-bucket/in/copy.jpg",
            b"",
            &[("x-amz-copy-source", "/test-bucket/in/a.jpg")],
        )
        .await,
        200
    );

    // 3. CompleteMultipartUpload (matching key).
    let init = srv
        .call("POST", "/test-bucket/in/mp.jpg?uploads", b"", &[])
        .await;
    assert_eq!(init.status, 200);
    let init_xml = String::from_utf8_lossy(&init.body);
    let upload_id = init_xml
        .split("<UploadId>")
        .nth(1)
        .and_then(|s| s.split("</UploadId>").next())
        .unwrap()
        .to_owned();
    let part = srv
        .call(
            "PUT",
            &format!("/test-bucket/in/mp.jpg?partNumber=1&uploadId={upload_id}"),
            b"part1",
            &[],
        )
        .await;
    assert_eq!(part.status, 200);
    let etag = part
        .headers
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let complete_xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    assert_eq!(
        srv.st(
            "POST",
            &format!("/test-bucket/in/mp.jpg?uploadId={upload_id}"),
            complete_xml.as_bytes(),
            &[],
        )
        .await,
        200
    );

    // 4. DeleteObject (matching key).
    assert_eq!(
        srv.st("DELETE", "/test-bucket/in/a.jpg", b"", &[]).await,
        204
    );

    // 5. DeleteObjects (one matching, one non-matching).
    let del_xml = b"<Delete><Object><Key>in/copy.jpg</Key></Object><Object><Key>other/b.png</Key></Object></Delete>";
    let md5 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        md5::Md5::digest(del_xml),
    );
    assert_eq!(
        srv.st(
            "POST",
            "/test-bucket?delete",
            del_xml,
            &[("content-md5", md5.as_str())],
        )
        .await,
        200
    );

    // Verify all 5 matching Function events with v2.1 JSON schema.
    let fn_events = fn_disp.events.lock().clone();
    assert_eq!(
        fn_events.len(),
        5,
        "expected exactly 5 matching function events"
    );
    let expected = [
        ("ObjectCreated:Put", "in/a.jpg"),
        ("ObjectCreated:Copy", "in/copy.jpg"),
        ("ObjectCreated:CompleteMultipartUpload", "in/mp.jpg"),
        ("ObjectRemoved:Delete", "in/a.jpg"),
        ("ObjectRemoved:Delete", "in/copy.jpg"),
    ];
    for ((arn, bucket_arn, ns, payload), (exp_event, exp_key)) in fn_events.iter().zip(expected) {
        assert_eq!(arn, fn_arn);
        assert_eq!(bucket_arn, "arn:aws:s3:::test-bucket");
        assert_eq!(ns, "root");
        let parsed: Value = serde_json::from_str(payload).unwrap();
        let rec = &parsed["Records"][0];
        assert_eq!(rec["eventVersion"], "2.1");
        assert_eq!(rec["eventSource"], "aws:s3");
        assert_eq!(rec["eventName"], exp_event);
        assert_eq!(rec["s3"]["configurationId"], "fn-trigger");
        assert_eq!(rec["s3"]["bucket"]["name"], "test-bucket");
        assert_eq!(rec["s3"]["bucket"]["arn"], "arn:aws:s3:::test-bucket");
        assert_eq!(rec["s3"]["object"]["key"], exp_key.replace('/', "%2F"));
    }

    // Verify SQS received both PutObject events (zero regression).
    assert_eq!(sqs.0.lock().len(), 2);

    srv.stop().await;
}
