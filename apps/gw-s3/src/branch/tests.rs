#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use super::handlers::BRANCH_ENVELOPE_PREFIX;
use super::http_wire::{
    BodyReadError, ChunkedDecoder, MAX_BRANCH_BODY_BYTES, ProxyTimeouts, ReadHeadError,
    read_full_body_with_limit, read_http_head_from,
};
use super::{BranchProxyState, serve_branch_proxy};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::{
    ObjectService,
    containers::{Container, Create, Directory, Kind as ContainerKind},
};
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, Result,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::Instant,
};

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct TestObjects(Mutex<ObjectMap>);

impl ObjectService for TestObjects {
    fn head_object(&self, ds: DatasetId, k: &str) -> Result<ObjectInfo> {
        let g = self.0.lock().unwrap();
        g.get(&(ds.0, k.into()))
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
        let mut m = self.0.lock().unwrap();
        let n = m.len() as u64 + 1;
        let f = FileReference {
            export_id: [1; 16],
            inode: n,
            generation: n,
            change: n,
        };
        let h = Some(ChunkId::from_bytes(&buf));
        let info = ObjectInfo::from_file(
            ds,
            k.into(),
            f,
            buf.len() as u64,
            h,
            meta.to_vec(),
            Some(1_700_000_000),
        )?;
        m.insert((ds.0, k.into()), (info.clone(), buf));
        Ok(info)
    }
    fn get_range(&self, o: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let m = self.0.lock().unwrap();
        let (_, b) = m
            .get(&(o.dataset_id.0, o.key.clone()))
            .ok_or(Error::NotFound)?;
        let s = off as usize;
        out.write_all(&b[s..s.saturating_add(len as usize).min(b.len())])?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, k: &str, _: ObjectCondition) -> Result<()> {
        self.0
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
        let m = self.0.lock().unwrap();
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
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::InvalidArgument("unsupported"))
    }
}

struct TestDir;
impl Directory for TestDir {
    fn containers(&self, _: ContainerKind) -> Result<Vec<Container>> {
        Ok(Vec::new())
    }
    fn create(&self, _: Create) -> Result<Container> {
        Err(Error::InvalidArgument("unsupported"))
    }
    fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
        Err(Error::InvalidArgument("unsupported"))
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

fn signed_head(m: &str, host: &str, tgt: &str, hash: &str, extra: &str) -> String {
    let date = "20261129T030000Z";
    let hdrs = [
        ("host", host),
        ("x-amz-content-sha256", hash),
        ("x-amz-date", date),
    ];
    let cred = SigV4Credentials {
        access_key: "AKWRITE01",
        secret_key: "SKWRITE01",
        region: "us-east-1",
        service: "s3",
    };
    let auth = sign_v4(cred, m, tgt, "", &hdrs, date, hash);
    format!(
        "{m} {tgt} HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {date}\r\nx-amz-content-sha256: {hash}\r\nAuthorization: {auth}\r\n{extra}\r\n"
    )
}

async fn read_resp(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = buf[end + 4..].to_vec();
    while body.len() < cl {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(cl);
    (head, body)
}

#[tokio::test]
async fn chunked_decoder_framing_limits_slowloris_and_pipelined_branch_isolation() {
    // 1. ChunkedDecoder overflow, size cap, and pipelined leftover preservation.
    for bad in [
        b"ffffffffffffffff\r\n".as_slice(),
        b"10000000000000000\r\n",
        b"+5\r\n",
    ] {
        let err = ChunkedDecoder::new(MAX_BRANCH_BODY_BYTES)
            .push(bad, Some(&mut Vec::new()))
            .unwrap_err();
        assert!(matches!(err, BodyReadError::InvalidArgument(_)) && err.status_and_code().0 == 400);
    }
    let err = ChunkedDecoder::new(64)
        .push(b"41\r\n", Some(&mut Vec::new()))
        .unwrap_err();
    assert!(err == BodyReadError::PayloadTooLarge && err.status_and_code().0 == 413);
    let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Tr: v\r\n\r\nGET /next HTTP/1.1\r\n";
    let (mut dec, mut out, mut used) = (ChunkedDecoder::new(MAX_BRANCH_BODY_BYTES), Vec::new(), 0);
    for b in wire.chunks(1) {
        let (n, done) = dec.push(b, Some(&mut out)).unwrap();
        used += n;
        if done {
            break;
        }
    }
    assert!(out == b"hello world" && &wire[used..] == b"GET /next HTTP/1.1\r\n");

    // 2. Direct Content-Length limit & slowloris header timeout.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let c1 = tokio::spawn(async move {
        let _s = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let (mut s1, _) = l.accept().await.unwrap();
    let t0 = Instant::now();
    let h = [("content-length".into(), "65".into())];
    let err = read_full_body_with_limit(&mut s1, &h, &mut Vec::new(), 64, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err == BodyReadError::PayloadTooLarge && t0.elapsed() < Duration::from_millis(500));
    c1.abort();

    let c2 = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /demo/k.txt HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let (mut s2, _) = l.accept().await.unwrap();
    let (_tx, mut rx) = watch::channel(false);
    let to = ProxyTimeouts {
        head_read: Duration::from_millis(50),
        ..Default::default()
    };
    let t0 = Instant::now();
    let err = read_http_head_from(&mut s2, &mut Vec::new(), false, to, &mut rx)
        .await
        .unwrap_err();
    assert!(matches!(err, ReadHeadError::Timeout) && t0.elapsed() < Duration::from_millis(500));
    c2.abort();

    // 3. Pipelined main PUT + branch PUT on one TCP socket isolates main vs branch storage.
    let il = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iaddr: SocketAddr = il.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hc = hits.clone();
    let isrv = tokio::spawn(async move {
        while let Ok((mut s, _)) = il.accept().await {
            let h = hc.clone();
            tokio::spawn(async move {
                let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .is_some_and(|p| buf.len() >= p + 11)
                    {
                        break;
                    }
                }
                h.fetch_add(1, Ordering::SeqCst);
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    let pl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let paddr = pl.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let objs = Arc::new(TestObjects::default());
    let st = Arc::new(BranchProxyState {
        objects: objs.clone(),
        catalog: Arc::new(TestDir),
        buckets: BTreeMap::from([("demo".into(), DatasetId(1))]),
        static_credentials: vec![s3::Credential {
            access_key: "AKWRITE01".into(),
            secret_key: "SKWRITE01".into(),
            buckets: vec!["demo".into()],
            read: true,
            write: true,
        }],
        authority: None,
        quarantine: Arc::new(auth::QuarantineSet::new()),
        writers: Arc::new(crate::shield::RecentWriterTracker::new()),
        shield: Arc::new(crate::shield::GatewayShieldDetector::with_defaults()),
        inner_s3_addr: iaddr,
    });
    let srv = tokio::spawn(async move { serve_branch_proxy(pl, st, rx).await });
    let host = paddr.to_string();
    let mut c = TcpStream::connect(paddr).await.unwrap();
    let p2 = b"exp-pipe";
    let ex2 = format!("Content-Length: {}\r\nConnection: close\r\n", p2.len());
    let mut buf =
        format!("PUT /demo/main.txt HTTP/1.1\r\nHost: {host}\r\nContent-Length: 7\r\n\r\nmain-v1")
            .into_bytes();
    buf.extend_from_slice(
        signed_head("PUT", &host, "/demo/main.txt", &sha256_hex(p2), &ex2).as_bytes(),
    );
    buf.extend_from_slice(p2);
    c.write_all(&buf).await.unwrap();
    let ((h1, _), (h2, _)) = (read_resp(&mut c).await, read_resp(&mut c).await);
    assert!(h1.starts_with("HTTP/1.1 200 OK") && h2.starts_with("HTTP/1.1 200 OK"));
    assert!(
        h2.to_ascii_lowercase().contains("x-gamja-branch: exp") && hits.load(Ordering::SeqCst) == 1
    );
    let key = format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1emain.txt");
    let stored = objs
        .0
        .lock()
        .unwrap()
        .get(&(1, key))
        .map(|(_, d)| d.clone());
    assert_eq!(stored.as_deref(), Some(b"exp-pipe".as_slice()));
    let _ = stop.send(true);
    srv.await.unwrap().unwrap();
    isrv.abort();
}
