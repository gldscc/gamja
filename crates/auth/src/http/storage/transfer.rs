use super::*;
use http_body_util::{StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Frame;
use std::io::{self, Read};
pub(crate) type Reply = Response<UnsyncBoxBody<Bytes, io::Error>>;
pub(crate) fn boxed(response: Response<Full<Bytes>>) -> Reply {
    response.map(|b| b.map_err(|never| match never {}).boxed_unsync())
}
fn denied(error: Error) -> Reply {
    if crate::quarantine::QuarantineSet::is_quarantine_error(&error) {
        return boxed(text(403, contracts::QUARANTINED_PRINCIPAL_MESSAGE));
    }
    boxed(text(
        match error {
            Error::Unauthorized => 401,
            Error::NotFound => 404,
            Error::InvalidArgument(_) => 400,
            Error::Conflict(_) => 409,
            Error::ResourceExhausted(_) => 429,
            _ => 503,
        },
        "file request denied",
    ))
}
pub(super) fn spawn_sync<T: Send + 'static>(
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<tokio::sync::oneshot::Receiver<Result<T>>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("console-transfer".into())
        .stack_size(1024 * 1024)
        .spawn(move || {
            let _ = tx.send(job());
        })?;
    Ok(rx)
}
struct UploadReader {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    current: Bytes,
    remaining: u64,
}
impl Read for UploadReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.remaining == 0 {
            return Ok(0);
        }
        while self.current.is_empty() {
            self.current = Bytes::new();
            self.current = self.rx.blocking_recv().ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "upload interrupted")
            })?;
        }
        let count = out
            .len()
            .min(self.current.len())
            .min(self.remaining as usize);
        out[..count].copy_from_slice(&self.current[..count]);
        self.current.advance(count);
        self.remaining -= count as u64;
        Ok(count)
    }
}
use bytes::Buf;
impl Authority {
    pub(in crate::http) async fn handle_file_download(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> Reply {
        let Ok(_http) = self.http_slots.clone().try_acquire_owned() else {
            return boxed(text(503, "busy"));
        };
        if !self.config.accepts_transport(
            peer,
            request
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
        ) {
            return boxed(text(403, "untrusted transport"));
        }
        match self.file_download(request).await {
            Ok(r) => r,
            Err(e) => denied(e),
        }
    }
    async fn file_download(&self, request: Request<Incoming>) -> Result<Reply> {
        if self.config.console.is_none() {
            return Err(Error::NotFound);
        }
        let _request = self.enter()?;
        let query = request.uri().query().unwrap_or("");
        if query.len() > 14 * 1024 {
            return Err(Error::InvalidArgument("query too long"));
        }
        let fields = form(query.as_bytes())?;
        let share = field(&fields, "share")?.to_owned();
        let path = field(&fields, "path")?.to_owned();
        let version = field(&fields, "version")?.to_owned();
        if version.len() > 128 {
            return Err(Error::InvalidArgument("invalid file version"));
        }
        let cookie = request_cookie(&request, "gamja_session").unwrap_or_default();
        let space = Space::from_path(request.uri().path());
        self.storage_access(&cookie, None, space, &share, &path, "get")
            .await?;
        let (s, p) = (share.clone(), path.clone());
        let node = self
            .storage_work(space, false, move |f| f.stat(&s, &p))
            .await?;
        if node.kind != "file" || node.version != version {
            return Err(Error::Conflict("file changed or is not regular".into()));
        }
        let mut response = Response::new(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/octet-stream"),
        );
        response.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from(node.size),
        );
        let name = url::form_urlencoded::byte_serialize(node.name.as_bytes())
            .collect::<String>()
            .replace('+', "%20");
        response.headers_mut().insert(
            "content-disposition",
            format!("attachment; filename=\"download\"; filename*=UTF-8''{name}")
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid file name"))?,
        );
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        super::super::console::security(&mut response);
        if request.method() == http::Method::HEAD || node.size == 0 {
            return Ok(response);
        }
        let permit = self
            .file_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("file transfers busy".into()))?;
        let (mut writer, rx) = streaming::channel(
            streaming::Config {
                buffer_bytes: 64 * 1024,
                buffer_count: 2,
            },
            node.size,
            self.config.memory_reserve.as_ref(),
        )?;
        let files = self.storage_port(space)?;
        let _completion = spawn_sync(move || {
            let _permit = permit;
            let files = files;
            let result = files.download(&share, &path, &version, &mut writer);
            writer.finish(result.map_err(|e| io::Error::other(e.to_string())));
            Ok(())
        })?;
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|frame| (frame.map(Frame::data), rx))
        });
        *response.body_mut() = StreamBody::new(stream).boxed_unsync();
        Ok(response)
    }
    pub(super) async fn file_upload(
        &self,
        request: Request<Incoming>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let fields = form(request.uri().query().unwrap_or("").as_bytes())?;
        let share = field(&fields, "share")?.to_owned();
        let path = field(&fields, "path")?.to_owned();
        let space = Space::from_path(request.uri().path());
        self.storage_access(cookie, Some(csrf), space, &share, &path, "put")
            .await?;
        let files = self.storage_port(space)?;
        if files
            .shares()
            .iter()
            .find(|s| s.id == share)
            .is_none_or(|s| s.read_only)
        {
            return Err(Error::Unauthorized);
        }
        let expected = request
            .headers()
            .get("if-match")
            .map(|v| v.to_str().map(|s| s.trim_matches('"').to_owned()))
            .transpose()
            .map_err(|_| Error::InvalidArgument("invalid expected version"))?;
        if expected
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 128)
        {
            return Err(Error::InvalidArgument("invalid expected version"));
        }
        let content_type = request
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        if content_type.len() > 1024 {
            return Err(Error::InvalidArgument("content type too long"));
        }
        let length = request
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(Error::InvalidArgument("Content-Length required"))?;
        if length > MAX_UPLOAD {
            return Ok(text(413, "file exceeds upload limit"));
        }
        let permit = self
            .file_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("file transfers busy".into()))?;
        let lease = self
            .config
            .memory_reserve
            .as_ref()
            .map(|r| r(4 * (length.min(64 * 1024) as usize + 256) + 4096))
            .transpose()?;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let mut incoming = request.into_body();
        let task = spawn_sync(move || {
            let _permit = permit;
            let _lease = lease;
            let files = files;
            let mut reader = UploadReader {
                rx,
                current: Bytes::new(),
                remaining: length,
            };
            match expected {
                Some(version) => files.replace(&share, &path, &version, &mut reader, &content_type),
                None => files.upload_typed(&share, &path, &mut reader, &content_type),
            }
        })?;
        let mut sent = 0u64;
        'incoming: while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|_| Error::InvalidArgument("incomplete upload"))?;
            if let Ok(data) = frame.into_data() {
                sent = sent
                    .checked_add(data.len() as u64)
                    .ok_or(Error::InvalidArgument("upload overflow"))?;
                if sent > length {
                    return Err(Error::InvalidArgument("upload exceeds Content-Length"));
                }
                for chunk in data.chunks(64 * 1024) {
                    if tx.send(Bytes::copy_from_slice(chunk)).await.is_err() {
                        break 'incoming;
                    }
                }
            }
        }
        drop(tx);
        let node = task
            .await
            .map_err(|_| Error::ResourceExhausted("upload worker failed".into()))??;
        if sent != length {
            return Err(Error::InvalidArgument("incomplete upload"));
        }
        let mut response = json(&node)?;
        *response.status_mut() = http::StatusCode::CREATED;
        Ok(response)
    }
}
