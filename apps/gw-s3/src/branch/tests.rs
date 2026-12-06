#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use super::{BranchMiddleware, BranchingObjectService, parse_branch_headers};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::branch::BRANCH_ENVELOPE_PREFIX;
use contracts::headers::{AS_OF, BRANCH, amz};
use contracts::{
    ObjectPublication, ObjectService, StateCondition, StateMutation, StatePage, StateStore,
    StateValue, branch::BranchSelector,
};
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage,
    PublicationRequest, Result,
};
use s3::{HttpMiddleware, RequestMeta, with_request_scope_sync};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;
type PubMap = BTreeMap<(u64, [u8; 32]), (ChunkId, ObjectInfo)>;

#[derive(Default)]
struct TestObjects {
    objects: Mutex<ObjectMap>,
    pubs: Mutex<PubMap>,
}

impl ObjectService for TestObjects {
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, ds: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.objects
            .lock()
            .unwrap()
            .get(&(ds.0, k.into()))
            .map(|(i, _)| i.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        ds: DatasetId,
        k: &str,
        r: &mut dyn Read,
        _: ObjectCondition,
        meta: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        self.put_object_bytes(ds, k, &buf, ObjectCondition::Any, meta)
    }

    fn put_object_bytes(
        &self,
        ds: DatasetId,
        k: &str,
        buf: &[u8],
        _: ObjectCondition,
        meta: &[u8],
    ) -> Result<ObjectInfo> {
        let mut m = self.objects.lock().unwrap();
        let n = m.len() as u64 + 1;
        let f = FileReference {
            export_id: [1; 16],
            inode: n,
            generation: n,
            change: n,
        };
        let info = ObjectInfo::from_file(
            ds,
            k.into(),
            f,
            buf.len() as u64,
            Some(ChunkId::from_bytes(buf)),
            meta.to_vec(),
            Some(1_700_000_000),
        )?;
        m.insert((ds.0, k.into()), (info.clone(), buf.to_vec()));
        Ok(info)
    }

    fn get_range(&self, o: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let m = self.objects.lock().unwrap();
        let (_, b) = m
            .get(&(o.dataset_id.0, o.key.clone()))
            .ok_or(Error::NotFound)?;
        let s = off as usize;
        out.write_all(&b[s..s.saturating_add(len as usize).min(b.len())])?;
        Ok(())
    }

    fn delete_object(&self, ds: DatasetId, k: &str, _: ObjectCondition) -> Result<()> {
        self.objects
            .lock()
            .unwrap()
            .remove(&(ds.0, k.into()))
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn list_objects(
        &self,
        ds: DatasetId,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<ObjectPage> {
        let m = self.objects.lock().unwrap();
        let objects = m
            .iter()
            .filter(|((d, k), _)| {
                *d == ds.0 && k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(lim)
            .map(|(_, (i, _))| i.clone())
            .collect();
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }

    fn rename_object(&self, ds: DatasetId, src: &str, dst: &str) -> Result<()> {
        let mut m = self.objects.lock().unwrap();
        let (mut info, bytes) = m.remove(&(ds.0, src.into())).ok_or(Error::NotFound)?;
        info.key = dst.into();
        m.insert((ds.0, dst.into()), (info, bytes));
        Ok(())
    }
}

impl ObjectPublication for TestObjects {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let map = self.pubs.lock().unwrap();
        let Some((sig, info)) = map.get(&(request.dataset_id.0, request.request_id.0)) else {
            return Ok(None);
        };
        if *sig != request.signature {
            return Err(Error::Conflict("publication signature mismatch".into()));
        }
        Ok(Some(info.clone()))
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        if let Some(existing) = self.lookup_publication(request)? {
            return Ok(existing);
        }
        let info = self.put_object(
            request.dataset_id,
            &request.key,
            input,
            request.condition,
            &request.application_metadata,
        )?;
        self.pubs.lock().unwrap().insert(
            (request.dataset_id.0, request.request_id.0),
            (request.signature, info.clone()),
        );
        Ok(info)
    }
}

#[derive(Default)]
struct TestStateStore(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for TestStateStore {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .map(StateValue::from))
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(key.into(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let map = self.0.lock().unwrap();
        let mut keys: Vec<String> = map
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let more = keys.len() > limit;
        keys.truncate(limit);
        let next_cursor = more.then(|| keys.last().cloned()).flatten();
        Ok(StatePage { keys, next_cursor })
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut map = self.0.lock().unwrap();
        for c in changes {
            match &c.condition {
                StateCondition::Any => {}
                StateCondition::Missing if map.contains_key(&c.key) => {
                    return Err(Error::Conflict("exists".into()));
                }
                StateCondition::Missing => {}
                StateCondition::Revision(rev)
                    if map.get(&c.key).map(|v| ChunkId::from_bytes(v)) != Some(*rev) =>
                {
                    return Err(Error::Conflict("revision".into()));
                }
                StateCondition::Revision(_) => {}
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => _ = map.insert(c.key.clone(), v.clone()),
                None => _ = map.remove(&c.key),
            }
        }
        Ok(())
    }
}

fn amz_date_now() -> String {
    let s = model::time::now_secs();
    let (days, rem) = ((s / 86_400) as i64, s % 86_400);
    let (h, m, sc) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, mo) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let yr = yoe as i64 + era * 400 + i64::from(mo <= 2);
    format!("{yr:04}{mo:02}{d:02}T{h:02}{m:02}{sc:02}Z")
}

#[allow(clippy::too_many_arguments)]
fn signed_raw_request(
    method: &str,
    host: &str,
    path: &str,
    query: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    ak: &str,
    sk: &str,
) -> Vec<u8> {
    let date = amz_date_now();
    let hash = sha256_hex(body);
    let hdrs = [
        ("host", host),
        (amz::CONTENT_SHA256, hash.as_str()),
        (amz::DATE, date.as_str()),
    ];
    let cred = SigV4Credentials {
        access_key: ak,
        secret_key: sk,
        region: "us-east-1",
        service: "s3",
    };
    let auth = sign_v4(cred, method, path, query, &hdrs, &date, &hash);
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut head = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host}\r\nx-amz-date: {date}\r\nx-amz-content-sha256: {hash}\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let mut wire = head.into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn read_http_response(stream: &mut TcpStream, carry: &mut Vec<u8>) -> (String, Vec<u8>) {
    let mut tmp = [0u8; 4096];
    let end = loop {
        if let Some(p) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        carry.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&carry[..end]).into_owned();
    carry.drain(..end + 4);
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while carry.len() < cl {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        carry.extend_from_slice(&tmp[..n]);
    }
    let body = carry.drain(..cl).collect();
    (head, body)
}

#[test]
fn middleware_header_parsing_and_validation() {
    let mw = BranchMiddleware;

    // Main/latest passthrough yields zero scope and zero response headers.
    for hdrs in [
        vec![],
        vec![(BRANCH.into(), "main".into())],
        vec![
            (BRANCH.into(), "main".into()),
            (AS_OF.into(), "latest".into()),
        ],
    ] {
        let sel = parse_branch_headers(&hdrs).unwrap();
        assert!(sel.is_main_latest());
        let decision = mw
            .on_request(&RequestMeta::from_slice("GET", "/demo/k.txt", &hdrs))
            .unwrap();
        assert!(decision.scope.is_none() && decision.response_headers.is_empty());
    }

    // Valid branch + as-of scope and response headers.
    let br_hdrs = vec![
        (BRANCH.into(), "feat-a".into()),
        (AS_OF.into(), "1700000000000".into()),
    ];
    let decision = mw
        .on_request(&RequestMeta::from_slice("GET", "/demo/k.txt", &br_hdrs))
        .unwrap();
    let sel = decision
        .scope
        .unwrap()
        .downcast::<BranchSelector>()
        .unwrap();
    assert_eq!(sel.branch_name.as_deref(), Some("feat-a"));
    assert_eq!(sel.as_of_ms, Some(1_700_000_000_000));
    assert_eq!(
        decision.response_headers,
        vec![(BRANCH, "feat-a".into()), (AS_OF, "1700000000000".into()),]
    );

    // POST on historical as-of is rejected with 400 InvalidArgument.
    let post_err = mw
        .on_request(&RequestMeta::from_slice("POST", "/demo/k.txt", &br_hdrs))
        .err()
        .unwrap();
    assert_eq!((post_err.status, post_err.code), (400, "InvalidArgument"));

    // Control separator (raw or percent-encoded) and invalid/duplicate headers return 400.
    for (path, hdrs) in [
        ("/demo/bad\x1ekey", vec![]),
        ("/demo/bad%1ekey", vec![]),
        ("/demo/bad%1Ekey", vec![]),
        ("/demo/k.txt", vec![(BRANCH.into(), "bad branch".into())]),
        (
            "/demo/k.txt",
            vec![(BRANCH.into(), "a".into()), (BRANCH.into(), "b".into())],
        ),
        ("/demo/k.txt", vec![(AS_OF.into(), "not-a-ts".into())]),
        (
            "/demo/k.txt",
            vec![(AS_OF.into(), "10".into()), (AS_OF.into(), "20".into())],
        ),
        (
            "/demo/dst.txt",
            vec![(amz::COPY_SOURCE.into(), "/demo/a%1ebr%1efoo".into())],
        ),
        (
            "/demo/dst.txt",
            vec![(amz::COPY_SOURCE.into(), "/demo/a\x1eb".into())],
        ),
        (
            "/demo/dst.txt",
            vec![(amz::COPY_SOURCE.into(), "/demo/a%00b".into())],
        ),
    ] {
        let err = mw
            .on_request(&RequestMeta::from_slice("GET", path, &hdrs))
            .err()
            .unwrap();
        assert_eq!((err.status, err.code), (400, "InvalidArgument"));
    }
}

#[test]
fn branching_object_service_isolates_envelopes_and_blocks_as_of_writes() {
    let raw = Arc::new(TestObjects::default());
    let svc = Arc::new(BranchingObjectService::new(raw.clone()));
    let ds = DatasetId(1);

    // Unscoped write lands directly on main.
    let main_info = svc
        .put_object_bytes(ds, "a.txt", b"main-val", ObjectCondition::Any, &[])
        .unwrap();
    assert_eq!(main_info.key, "a.txt");

    // Branch-scoped write lands under \x1ebr\x1e envelope, but returns clean keys.
    let exp = Arc::new(BranchSelector {
        branch_name: Some("exp".into()),
        as_of_ms: None,
    });
    with_request_scope_sync(Some(exp.clone()), || {
        let info = svc
            .put_object_bytes(ds, "a.txt", b"exp-val", ObjectCondition::Any, &[])
            .unwrap();
        assert_eq!(info.key, "a.txt");

        let head = svc.head_object(ds, "a.txt").unwrap();
        assert_eq!((head.key.as_str(), head.size), ("a.txt", 7));

        let mut got = Vec::new();
        svc.get_range(&head, 0, head.size, &mut got).unwrap();
        assert_eq!(got, b"exp-val");

        let page = svc.list_objects(ds, "", None, 16).unwrap();
        assert_eq!(page.objects.len(), 1);
        assert_eq!(page.objects[0].key, "a.txt");

        svc.rename_object(ds, "a.txt", "b.txt").unwrap();
        assert!(svc.head_object(ds, "b.txt").is_ok());
        svc.delete_object(ds, "b.txt", ObjectCondition::Any)
            .unwrap();
        assert!(matches!(svc.head_object(ds, "b.txt"), Err(Error::NotFound)));
    });

    // Main object remained untouched.
    let mut main_out = Vec::new();
    let main_head = svc.head_object(ds, "a.txt").unwrap();
    svc.get_range(&main_head, 0, main_head.size, &mut main_out)
        .unwrap();
    assert_eq!(main_out, b"main-val");

    // Historical as-of scope rejects all mutating operations.
    let hist = Arc::new(BranchSelector {
        branch_name: Some("exp".into()),
        as_of_ms: Some(1000),
    });
    with_request_scope_sync(Some(hist), || {
        assert!(matches!(
            svc.put_object_bytes(ds, "a.txt", b"no", ObjectCondition::Any, &[]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            svc.clone().prepare_put(ds, "a.txt", 2),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            svc.delete_object(ds, "a.txt", ObjectCondition::Any),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            svc.rename_object(ds, "a.txt", "b.txt"),
            Err(Error::InvalidArgument(_))
        ));
    });
}

struct BranchTestProvider;

#[async_trait::async_trait]
impl s3::CredentialProvider for BranchTestProvider {
    async fn lookup(&self, access_key: &str) -> Result<Option<s3::SigningCredential>> {
        let sk = match access_key {
            "AKWRITE01" => "SKWRITE01",
            "AKREAD01" => "SKREAD01",
            _ => return Ok(None),
        };
        Ok(Some(s3::SigningCredential {
            secret_key: sk.into(),
            session_token: None,
            expires_at: None,
            principal: format!("user:{access_key}"),
        }))
    }

    async fn authorize(
        &self,
        access_key: &str,
        _: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let in_demo = resource == "arn:aws:s3:::demo" || resource.starts_with("arn:aws:s3:::demo/");
        if !in_demo {
            return Ok(false);
        }
        match access_key {
            "AKWRITE01" => Ok(true),
            "AKREAD01" => Ok(contracts::iam_actions::is_read_only_s3_action(action)),
            _ => Ok(false),
        }
    }
}

#[tokio::test]
async fn inprocess_s3_middleware_pipelined_branch_isolation_range_list_and_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let raw = Arc::new(TestObjects::default());
    let objects: Arc<dyn ObjectService> = Arc::new(BranchingObjectService::new(raw.clone()));
    let mut cfg = s3::Config::new(
        dir.path().to_path_buf(),
        s3::PersistentState {
            records: Arc::new(TestStateStore::default()),
            parts: Arc::new(TestObjects::default()),
        },
    );
    cfg.security.buckets.insert("demo".into(), DatasetId(1));
    cfg.security.credential_provider = Some(Arc::new(BranchTestProvider));
    let gw = s3::Gateway::new(objects, cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, mut stopping) = watch::channel(false);
    let gw_srv = gw.clone();
    let srv = tokio::spawn(async move {
        gw_srv
            .serve_with_middleware(
                listener,
                async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                },
                Some(Arc::new(BranchMiddleware)),
            )
            .await
    });

    let host = addr.to_string();
    let mut conn = TcpStream::connect(addr).await.unwrap();
    let mut carry = Vec::new();

    // 1. Pipelined main PUT + branch PUT on one TCP socket isolates main vs branch storage.
    let mut wire = signed_raw_request(
        "PUT",
        &host,
        "/demo/main.txt",
        "",
        b"main-v1",
        &[],
        "AKWRITE01",
        "SKWRITE01",
    );
    wire.extend_from_slice(&signed_raw_request(
        "PUT",
        &host,
        "/demo/main.txt",
        "",
        b"exp-pipe-payload",
        &[(BRANCH, "exp")],
        "AKWRITE01",
        "SKWRITE01",
    ));
    conn.write_all(&wire).await.unwrap();
    let (h1, _) = read_http_response(&mut conn, &mut carry).await;
    let (h2, _) = read_http_response(&mut conn, &mut carry).await;
    assert!(h1.starts_with("HTTP/1.1 200 OK"), "{h1}");
    assert!(!h1.to_ascii_lowercase().contains("x-gamja-branch:"));
    assert!(h2.starts_with("HTTP/1.1 200 OK"), "{h2}");
    assert!(h2.to_ascii_lowercase().contains("x-gamja-branch: exp"));

    let env_key = format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1emain.txt");
    {
        let map = raw.objects.lock().unwrap();
        assert_eq!(
            map.get(&(1, "main.txt".into())).map(|(_, d)| d.as_slice()),
            Some(b"main-v1".as_slice())
        );
        assert_eq!(
            map.get(&(1, env_key)).map(|(_, d)| d.as_slice()),
            Some(b"exp-pipe-payload".as_slice())
        );
    }

    // 2. Streaming Range GET (206 Partial Content) on branch via s3::Gateway directly.
    let range_req = signed_raw_request(
        "GET",
        &host,
        "/demo/main.txt",
        "",
        b"",
        &[(BRANCH, "exp"), ("Range", "bytes=4-7")],
        "AKREAD01",
        "SKREAD01",
    );
    conn.write_all(&range_req).await.unwrap();
    let (rh, rb) = read_http_response(&mut conn, &mut carry).await;
    assert!(rh.starts_with("HTTP/1.1 206 Partial Content"), "{rh}");
    assert!(rh.to_ascii_lowercase().contains("x-gamja-branch: exp"));
    assert_eq!(rb, b"pipe");

    // 3. ListObjectsV2 on branch strips envelope prefix cleanly.
    let list_req = signed_raw_request(
        "GET",
        &host,
        "/demo",
        "list-type=2",
        b"",
        &[(BRANCH, "exp")],
        "AKREAD01",
        "SKREAD01",
    );
    conn.write_all(&list_req).await.unwrap();
    let (lh, lb) = read_http_response(&mut conn, &mut carry).await;
    let xml = String::from_utf8_lossy(&lb);
    assert!(lh.starts_with("HTTP/1.1 200 OK"), "{lh}");
    assert!(lh.to_ascii_lowercase().contains("x-gamja-branch: exp"));
    assert!(xml.contains("<Key>main.txt</Key>"), "{xml}");
    assert!(!xml.contains(BRANCH_ENVELOPE_PREFIX), "{xml}");

    // 4. Historical as-of PUT returns 400 for writer and 403 for read-only user.
    let ro_writer_req = signed_raw_request(
        "PUT",
        &host,
        "/demo/main.txt",
        "",
        b"nope",
        &[(BRANCH, "exp"), (AS_OF, "1000")],
        "AKWRITE01",
        "SKWRITE01",
    );
    conn.write_all(&ro_writer_req).await.unwrap();
    let (wh, _) = read_http_response(&mut conn, &mut carry).await;
    assert!(wh.starts_with("HTTP/1.1 400 Bad Request"), "{wh}");

    let ro_reader_req = signed_raw_request(
        "PUT",
        &host,
        "/demo/main.txt",
        "",
        b"nope",
        &[(BRANCH, "exp"), (AS_OF, "1000")],
        "AKREAD01",
        "SKREAD01",
    );
    conn.write_all(&ro_reader_req).await.unwrap();
    let (dh, _) = read_http_response(&mut conn, &mut carry).await;
    assert!(dh.starts_with("HTTP/1.1 403 Forbidden"), "{dh}");

    // 5. Branch DELETE removes only the branch copy; main stays intact.
    let del_req = signed_raw_request(
        "DELETE",
        &host,
        "/demo/main.txt",
        "",
        b"",
        &[(BRANCH, "exp"), ("Connection", "close")],
        "AKWRITE01",
        "SKWRITE01",
    );
    conn.write_all(&del_req).await.unwrap();
    let (del_h, _) = read_http_response(&mut conn, &mut carry).await;
    assert!(del_h.starts_with("HTTP/1.1 204 No Content"), "{del_h}");
    assert!(del_h.to_ascii_lowercase().contains("x-gamja-branch: exp"));
    assert!(
        raw.objects
            .lock()
            .unwrap()
            .contains_key(&(1, "main.txt".into()))
    );

    let _ = stop.send(true);
    srv.await.unwrap().unwrap();
    gw.quiesce(Duration::from_secs(2)).await.unwrap();
}

fn build_gateway_for_branch_mpu(
    dir: &std::path::Path,
    raw: Arc<TestObjects>,
    records: Arc<TestStateStore>,
    parts: Arc<TestObjects>,
) -> s3::Gateway {
    let objects: Arc<dyn ObjectService> = Arc::new(BranchingObjectService::new(raw));
    let mut cfg = s3::Config::new(dir.to_path_buf(), s3::PersistentState { records, parts });
    cfg.security.buckets.insert("demo".into(), DatasetId(1));
    cfg.security.credential_provider = Some(Arc::new(BranchTestProvider));
    s3::Gateway::new(objects, cfg).unwrap()
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open).unwrap() + open.len();
    let end = xml[start..].find(&close).unwrap() + start;
    &xml[start..end]
}

#[tokio::test]
async fn multipart_upload_persists_initiating_branch_across_stateless_replicas() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let raw = Arc::new(TestObjects::default());
    let records = Arc::new(TestStateStore::default());
    let parts = Arc::new(TestObjects::default());

    // Replica 1 initiates multipart upload on branch `exp`.
    let gw1 =
        build_gateway_for_branch_mpu(dir1.path(), raw.clone(), records.clone(), parts.clone());
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = l1.local_addr().unwrap();
    let (stop1, mut sr1) = watch::channel(false);
    let g1 = gw1.clone();
    let s1 = tokio::spawn(async move {
        g1.serve_with_middleware(
            l1,
            async move {
                if !*sr1.borrow() {
                    let _ = sr1.changed().await;
                }
            },
            Some(Arc::new(BranchMiddleware)),
        )
        .await
    });

    let mut c1 = TcpStream::connect(addr1).await.unwrap();
    let mut carry1 = Vec::new();
    let init = signed_raw_request(
        "POST",
        &addr1.to_string(),
        "/demo/mpu.bin",
        "uploads=",
        b"",
        &[(BRANCH, "exp"), ("Connection", "close")],
        "AKWRITE01",
        "SKWRITE01",
    );
    c1.write_all(&init).await.unwrap();
    let (ih, ib) = read_http_response(&mut c1, &mut carry1).await;
    assert!(ih.starts_with("HTTP/1.1 200 OK"), "{ih}");
    let upload_id = xml_tag(&String::from_utf8_lossy(&ib), "UploadId").to_owned();

    // Replica 1 shuts down; Replica 2 starts with only the shared StateStore & ObjectService.
    let _ = stop1.send(true);
    s1.await.unwrap().unwrap();
    gw1.quiesce(Duration::from_secs(2)).await.unwrap();

    let gw2 =
        build_gateway_for_branch_mpu(dir2.path(), raw.clone(), records.clone(), parts.clone());
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    let (stop2, mut sr2) = watch::channel(false);
    let g2 = gw2.clone();
    let s2 = tokio::spawn(async move {
        g2.serve_with_middleware(
            l2,
            async move {
                if !*sr2.borrow() {
                    let _ = sr2.changed().await;
                }
            },
            Some(Arc::new(BranchMiddleware)),
        )
        .await
    });

    let mut c2 = TcpStream::connect(addr2).await.unwrap();
    let mut carry2 = Vec::new();
    let host2 = addr2.to_string();

    // UploadPart on Replica 2 WITHOUT x-gamja-branch header succeeds on the persisted session.
    let part_req = signed_raw_request(
        "PUT",
        &host2,
        "/demo/mpu.bin",
        &format!("partNumber=1&uploadId={upload_id}"),
        b"branch-part-payload",
        &[],
        "AKWRITE01",
        "SKWRITE01",
    );
    c2.write_all(&part_req).await.unwrap();
    let (ph, _) = read_http_response(&mut c2, &mut carry2).await;
    assert!(ph.starts_with("HTTP/1.1 200 OK"), "{ph}");
    let etag = ph
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("etag").then(|| v.trim())
        })
        .unwrap()
        .to_owned();

    // Completing with a DIFFERENT explicit x-gamja-branch fails closed (NoSuchUpload).
    let complete_xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    let wrong_branch = signed_raw_request(
        "POST",
        &host2,
        "/demo/mpu.bin",
        &format!("uploadId={upload_id}"),
        complete_xml.as_bytes(),
        &[(BRANCH, "other-branch")],
        "AKWRITE01",
        "SKWRITE01",
    );
    c2.write_all(&wrong_branch).await.unwrap();
    let (wh, _) = read_http_response(&mut c2, &mut carry2).await;
    assert!(wh.starts_with("HTTP/1.1 404 Not Found"), "{wh}");

    // CompleteMultipartUpload on Replica 2 WITHOUT x-gamja-branch header commits onto `exp`, NOT `main`!
    let complete_req = signed_raw_request(
        "POST",
        &host2,
        "/demo/mpu.bin",
        &format!("uploadId={upload_id}"),
        complete_xml.as_bytes(),
        &[("Connection", "close")],
        "AKWRITE01",
        "SKWRITE01",
    );
    c2.write_all(&complete_req).await.unwrap();
    let (ch, _) = read_http_response(&mut c2, &mut carry2).await;
    assert!(ch.starts_with("HTTP/1.1 200 OK"), "{ch}");

    let exp_env = format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1empu.bin");
    {
        let map = raw.objects.lock().unwrap();
        assert!(
            !map.contains_key(&(1, "mpu.bin".into())),
            "main branch must remain untouched"
        );
        assert_eq!(
            map.get(&(1, exp_env)).map(|(_, d)| d.as_slice()),
            Some(b"branch-part-payload".as_slice())
        );
    }

    let _ = stop2.send(true);
    s2.await.unwrap().unwrap();
    gw2.quiesce(Duration::from_secs(2)).await.unwrap();
}
