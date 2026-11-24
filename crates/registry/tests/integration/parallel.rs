//! Native concurrency regression/diagnostic; client buffers are not server RSS measurements.
use crate::support::{DATASET, TestAuth, begin, client};
use contracts::ObjectService;
use model::*;
use registry::{Config, Gateway};
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};
struct Observed {
    inner: Arc<dyn ObjectService>,
    errors: Arc<Mutex<Vec<String>>>,
}
impl Observed {
    fn note<T>(&self, result: Result<T>) -> Result<T> {
        if let Err(error) = &result {
            self.errors.lock().unwrap().push(match error {
                Error::ResourceExhausted(message) => format!("resource:{message}"),
                Error::Io(error) => format!("io:{:?}", error.kind()),
                _ => "other".into(),
            });
        }
        result
    }
}
impl ObjectService for Observed {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.note(self.inner.head_object(dataset, key))
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        meta: &[u8],
    ) -> Result<ObjectInfo> {
        self.note(self.inner.put_object(dataset, key, input, condition, meta))
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.note(self.inner.get_range(object, offset, length, output))
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.note(self.inner.delete_object(dataset, key, condition))
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.note(self.inner.list_objects(dataset, prefix, after, limit))
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.note(self.inner.rename_object(dataset, source, destination))
    }
}
fn random_payload(seed: u64) -> Vec<u8> {
    let mut out = vec![0; 8 * 1024 * 1024];
    let mut state = seed;
    for part in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        part.copy_from_slice(&state.to_le_bytes());
    }
    out
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "heavy: parallel 8 MiB uploads stress test (run via mise run test:heavy)"]
async fn parallel_eight_mib_uploads_fit_default_native_budget() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        dir.path().join("pool.img"),
        1024 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let errors = Arc::new(Mutex::new(Vec::new()));
    let objects = Arc::new(Observed {
        inner: pool.tenant_protocol_objects("registry-parallel").unwrap(),
        errors: errors.clone(),
    });
    let records = pool.protocol_records("registry-state").unwrap();
    let config = Config::new(DATASET, dir.path().join("spool"));
    let gateway = Gateway::new(objects, records.clone(), config, Arc::new(TestAuth)).unwrap();
    let server = gateway.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopping) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        server
            .serve(listener, async {
                let _ = stopping.await;
            })
            .await
    });
    let mut statuses = Vec::new();
    for round in 0..4 {
        let first = random_payload(17 + round * 2);
        let second = random_payload(18 + round * 2);
        let a = begin(address, "parallel/repo", "writer").await;
        let b = begin(address, "parallel/repo", "writer").await;
        let first_path = client::parameter(&a, "digest", &client::digest(&first));
        let second_path = client::parameter(&b, "digest", &client::digest(&second));
        let (a, b) = tokio::join!(
            client::call(address, "PUT", &first_path, &first, &[], Some("writer")),
            client::call(address, "PUT", &second_path, &second, &[], Some("writer"))
        );
        statuses.push((a.status, b.status));
    }
    let _ = stop.send(());
    task.await.unwrap().unwrap();
    gateway.quiesce(Duration::from_secs(5)).await.unwrap();
    let budget = pool.raw_store().budget_stats();
    eprintln!(
        "registry parallel statuses={statuses:?} backend_errors={:?} requested_peak={} used={}",
        errors.lock().unwrap(),
        budget.peak_bytes,
        budget.used_bytes
    );
    assert!(
        statuses.iter().all(|(a, b)| *a == 201 && *b == 201),
        "parallel uploads failed: {statuses:?}; errors={:?}",
        errors.lock().unwrap()
    );
    let control: serde_json::Value =
        serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
    assert_eq!(control["uploads"], 0);
    assert_eq!(control["bytes"], 0);
}
