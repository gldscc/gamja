//! Main-owner administration only. This is not a storage-agent protocol.
mod commit_metrics;
pub use commit_metrics::{CommitMetricPhase, CommitMetricsStatus};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader as AsyncReader},
    net::UnixListener,
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlRequest {
    Status,
    NfsPairing,
    NfsBatching,
    FrameReads,
    CommitMetrics {
        #[serde(default)]
        phase: CommitMetricPhase,
    },
    Drain,
    Handoff,
    HandoffToFile,
    Restart,
    ReplaceDevice {
        device: u32,
        target: PathBuf,
        image_capacity: Option<u64>,
    },
    RemoveDevice {
        device: u32,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NfsPairingStatus {
    pub received_pairs: u64,
    pub eligible_pairs: u64,
    pub committed_pairs: u64,
    pub unsupported_pairs: u64,
    pub failed_pairs: u64,
}
impl From<nfs::PairStats> for NfsPairingStatus {
    fn from(stats: nfs::PairStats) -> Self {
        Self {
            received_pairs: stats.received_pairs,
            eligible_pairs: stats.eligible_pairs,
            committed_pairs: stats.committed_pairs,
            unsupported_pairs: stats.unsupported_pairs,
            failed_pairs: stats.failed_pairs,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NfsBatchingStatus {
    pub groups_committed: u64,
    pub write_requests_committed: u64,
    pub max_records: u64,
    pub groups_failed: u64,
    pub buffer_refusals: u64,
    pub fallbacks: u64,
    #[serde(default)]
    pub state_unlocked_groups: u64,
    #[serde(default)]
    pub backend_ns_total: u64,
    #[serde(default)]
    pub backend_ns_max: u64,
    #[serde(default)]
    pub state_reacquire_ns_total: u64,
    #[serde(default)]
    pub state_reacquire_ns_max: u64,
}
impl From<nfs::BatchStats> for NfsBatchingStatus {
    fn from(stats: nfs::BatchStats) -> Self {
        Self {
            groups_committed: stats.groups_committed,
            write_requests_committed: stats.write_requests_committed,
            max_records: stats.max_records,
            groups_failed: stats.groups_failed,
            buffer_refusals: stats.buffer_refusals,
            fallbacks: stats.fallbacks,
            state_unlocked_groups: stats.state_unlocked_groups,
            backend_ns_total: stats.backend_ns_total,
            backend_ns_max: stats.backend_ns_max,
            state_reacquire_ns_total: stats.state_reacquire_ns_total,
            state_reacquire_ns_max: stats.state_reacquire_ns_max,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrameReadsStatus {
    pub ranges: u64,
    pub chunks: u64,
    pub logical_bytes: u64,
    pub live_chunk_loans: usize,
    pub peak_chunk_loans: usize,
}
impl From<pool::blob::NativeFrameStats> for FrameReadsStatus {
    fn from(s: pool::blob::NativeFrameStats) -> Self {
        Self {
            ranges: s.ranges,
            chunks: s.chunks,
            logical_bytes: s.logical_bytes,
            live_chunk_loans: s.live_chunk_loans,
            peak_chunk_loans: s.peak_chunk_loans,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlReply {
    pub ok: bool,
    pub phase: String,
    pub group: String,
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3: Option<std::net::SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<std::net::SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nfs: Option<std::net::SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<std::net::SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfs_pairing: Option<NfsPairingStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfs_batching: Option<NfsBatchingStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_metrics: Option<CommitMetricsStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_reads: Option<FrameReadsStatus>,
}
pub(crate) struct Command {
    pub request: ControlRequest,
    pub reply: oneshot::Sender<ControlReply>,
}
pub(crate) struct Running {
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}
impl Running {
    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("native administration task failed".into()))?
    }
}
struct Socket {
    path: PathBuf,
    inode: u64,
}
impl Drop for Socket {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| metadata.ino() == self.inode && metadata.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
pub(crate) fn prepare_directory(path: &Path) -> Result<()> {
    let parent = path.parent().ok_or(Error::InvalidArgument(
        "control socket must have a parent directory",
    ))?;
    if !parent.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(parent)?;
    }
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::InvalidArgument(
            "control socket parent must be a private0700 directory",
        ));
    }

    Ok(())
}
pub(crate) fn serve(path: &Path, commands: mpsc::Sender<Command>) -> Result<Running> {
    prepare_directory(path)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            return Err(Error::Conflict(
                "control path already exists and is not a socket".into(),
            ));
        }
        match UnixStream::connect(path) {
            Ok(_) => {
                return Err(Error::Conflict(
                    "control socket is already accepting connections".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path)?
            }
            Err(error) => return Err(error.into()),
        }
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let socket = Socket {
        path: path.to_owned(),
        inode: fs::symlink_metadata(path)?.ino(),
    };
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let (stop, mut stopping) = watch::channel(false);
    let task = tokio::spawn(async move {
        let _socket = socket;
        loop {
            if *stopping.borrow() {
                break;
            }
            let accepted =
                tokio::select! {_ = stopping.changed()=>break,result=listener.accept()=>result};
            let (mut stream, _) = accepted?;
            let mut bytes = Vec::with_capacity(256);
            let read = tokio::time::timeout(
                Duration::from_secs(2),
                AsyncReader::new((&mut stream).take(4097)).read_until(b'\n', &mut bytes),
            )
            .await;
            if !matches!(read, Ok(Ok(_))) || bytes.len() > 4096 || bytes.last() != Some(&b'\n') {
                continue;
            }
            let request = match serde_json::from_slice::<ControlRequest>(&bytes) {
                Ok(request) => request,
                Err(_) => continue,
            };
            let (reply, receive) = oneshot::channel();
            if commands.try_send(Command { request, reply }).is_err() {
                continue;
            }
            let response = match tokio::select! {biased; result=receive=>result,_=stopping.changed()=>break}
            {
                Ok(response) => response,
                Err(_) => break,
            };
            let mut bytes =
                serde_json::to_vec(&response).map_err(|e| Error::Backend(Box::new(e)))?;
            if bytes.len() > 8192 {
                return Err(Error::Corruption(
                    "native control reply exceeds bound".into(),
                ));
            }
            bytes.push(b'\n');
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.write_all(&bytes)).await;
        }
        Ok(())
    });
    Ok(Running { stop, task })
}
/// Bounded synchronous CLI helper. The socket must be inside the owner's private directory.
pub fn control(socket: &Path, request: &ControlRequest) -> Result<ControlReply> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(86410)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut bytes = serde_json::to_vec(request).map_err(|e| Error::Backend(Box::new(e)))?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    let mut reply = Vec::new();
    BufReader::new(stream)
        .take(8193)
        .read_until(b'\n', &mut reply)?;
    if reply.len() > 8192 || reply.last() != Some(&b'\n') {
        return Err(Error::Corruption(
            "invalid or oversized owner-control reply".into(),
        ));
    }
    serde_json::from_slice(&reply)
        .map_err(|_| Error::Corruption("invalid owner-control JSON reply".into()))
}
use std::io::Read;
use tokio::io::AsyncReadExt;
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(crate) fn handoff_path(socket: &Path) -> PathBuf {
    socket.with_extension("handoff.json")
}
pub(crate) fn save_handoff(socket: &Path, token: &nfs::HandoffToken) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = handoff_path(socket);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let bytes = serde_json::to_vec(&serde_json::json!({"handoff_token":hex(&token.encode())}))
        .map_err(|e| Error::Backend(Box::new(e)))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    File::open(
        path.parent()
            .ok_or(Error::InvalidArgument("handoff path has no parent"))?,
    )?
    .sync_all()?;
    eprintln!("Handoff token saved: {}", path.display());
    Ok(())
}
use std::fs::File;

pub(crate) fn load_handoff(socket: &Path) -> Result<Option<nfs::HandoffToken>> {
    let path = handoff_path(socket);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 || metadata.len() > 4096 {
        return Err(Error::InvalidArgument("invalid private handoff file"));
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Saved {
        handoff_token: String,
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(4097).read_to_end(&mut bytes)?;
    let saved: Saved = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Corruption("invalid handoff file".into()))?;
    if saved.handoff_token.len() != 128 || !saved.handoff_token.is_ascii() {
        return Err(Error::InvalidArgument("invalid handoff token length"));
    }
    let mut token = [0; 64];
    for (i, byte) in token.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&saved.handoff_token[2 * i..2 * i + 2], 16)
            .map_err(|_| Error::InvalidArgument("invalid handoff token encoding"))?;
    }
    nfs::HandoffToken::decode(&token)
        .map(Some)
        .map_err(Error::Io)
}
