//! One durable administrative intent. Never stores credentials or an NFS handoff token.
use super::{
    config::Settings,
    control::{ControlRequest, hex},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: u64,
    pub group: String,
    pub device_uuid: Option<String>,
    pub phase: String,
    pub copied: u64,
    pub total: u64,
    pub attempts: u32,
    pub request: ControlRequest,
    pub error: Option<String>,
}
impl Record {
    fn validate(&self) -> Result<()> {
        let identity = |s: &str| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let request = match &self.request {
            ControlRequest::Restart => self.device_uuid.is_none(),
            ControlRequest::RemoveDevice { device } => {
                *device != 0 && self.device_uuid.as_deref().is_some_and(identity)
            }
            ControlRequest::ReplaceDevice {
                target,
                image_capacity,
                ..
            } => {
                target.is_absolute()
                    && target.as_os_str().len() <= 2048
                    && self.device_uuid.as_deref().is_some_and(identity)
                    && image_capacity.is_none_or(volume::format::capacity_valid)
            }
            _ => false,
        };
        if self.id == 0
            || !identity(&self.group)
            || !(1..=3).contains(&self.attempts)
            || self.copied > self.total
            || self.error.as_ref().is_some_and(|e| e.len() > 2048)
            || !matches!(
                self.phase.as_str(),
                "draining" | "copying" | "restarting" | "complete" | "failed"
            )
            || !request
        {
            return Err(Error::Corruption(
                "invalid administrative operation record".into(),
            ));
        }
        Ok(())
    }
}
const RAW_KEY: &[u8] = b"\x80pool/admin/operation/v1";
fn persist(pool: &pool::Pool, r: &Record) -> Result<()> {
    r.validate()?;
    let bytes = serde_json::to_vec(r).map_err(|e| Error::Backend(Box::new(e)))?;
    if bytes.len() > 16384 {
        return Err(Error::InvalidArgument("operation intent exceeds16KiB"));
    }
    let store = pool.raw_store();
    let mut tx = store.begin_write_wait(Duration::from_secs(2))?;
    tx.put(RAW_KEY, &bytes)?;
    tx.commit()?;
    Ok(())
}
pub fn recover_journal(settings: &Settings, pool: &pool::Pool) -> Result<()> {
    if let Some(bytes) = pool.raw_store().get(RAW_KEY)? {
        let record: Record = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Corruption("invalid raw operation intent".into()))?;
        record.validate()?;
        if record.group != hex(&pool.id()) {
            return Err(Error::Conflict("raw operation group mismatch".into()));
        }
        if read(&settings.control_socket)
            .ok()
            .flatten()
            .as_ref()
            .is_none_or(|cached| {
                cached.id != record.id
                    || cached.group != record.group
                    || cached.device_uuid != record.device_uuid
                    || serde_json::to_value(&cached.request).ok()
                        != serde_json::to_value(&record.request).ok()
                    || ((record.phase == "complete" || record.phase == "failed")
                        && cached.phase != record.phase)
                    || (record.phase == "draining" && cached.phase == "complete")
            })
        {
            write(&settings.control_socket, &record)?;
        }
    }
    Ok(())
}
pub fn path(socket: &Path) -> PathBuf {
    socket.with_extension("operation.json")
}
pub fn read(socket: &Path) -> Result<Option<Record>> {
    let p = path(socket);
    let metadata = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 || metadata.len() > 16384 {
        return Err(Error::InvalidArgument("invalid private operation journal"));
    }
    let mut bytes = Vec::new();
    File::open(p)?.take(16385).read_to_end(&mut bytes)?;
    let record: Record = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Corruption("invalid operation journal".into()))?;
    record.validate()?;
    Ok(Some(record))
}
pub fn write(socket: &Path, r: &Record) -> Result<()> {
    r.validate()?;
    let p = path(socket);
    let parent = p
        .parent()
        .ok_or(Error::InvalidArgument("operation parent missing"))?;
    if !parent.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::InvalidArgument(
            "operation parent must be private0700",
        ));
    }
    let temporary = p.with_extension("operation.pending");
    if fs::symlink_metadata(&temporary).is_ok() {
        fs::remove_file(&temporary)?;
    }
    let bytes = serde_json::to_vec(r).map_err(|e| Error::Backend(Box::new(e)))?;
    if bytes.len() > 16384 {
        return Err(Error::InvalidArgument("operation journal exceeds16KiB"));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, &p)?;
    File::open(
        p.parent()
            .ok_or(Error::InvalidArgument("journal parent missing"))?,
    )?
    .sync_all()?;
    Ok(())
}
pub fn validate(settings: &Settings, pool: &pool::Pool, request: &ControlRequest) -> Result<()> {
    match request {
        ControlRequest::ReplaceDevice { device, target, .. } => {
            if !settings.console.join_candidates.contains(target) {
                return Err(Error::InvalidArgument("replacement path is not approved"));
            }
            if !pool.stats()?.devices.iter().any(|d| d.id == *device) {
                return Err(Error::NotFound);
            }
        }
        ControlRequest::RemoveDevice { device } => {
            if *device == 0 {
                return Err(Error::InvalidArgument("control member must be replaced"));
            }
            if !pool.stats()?.devices.iter().any(|d| d.id == *device) {
                return Err(Error::NotFound);
            }
        }
        ControlRequest::Restart => {}
        _ => return Err(Error::InvalidArgument("not an automatic owner operation")),
    }
    if super::control::handoff_path(&settings.control_socket).exists() {
        return Err(Error::Conflict(
            "consume the previous handoff file first".into(),
        ));
    }
    Ok(())
}
pub fn begin(settings: &Settings, pool: &pool::Pool, request: ControlRequest) -> Result<Record> {
    let stats = pool.stats()?;
    let uuid = match &request {
        ControlRequest::ReplaceDevice { device, .. } | ControlRequest::RemoveDevice { device } => {
            stats
                .devices
                .iter()
                .find(|d| d.id == *device)
                .map(|d| hex(&d.uuid))
        }
        _ => None,
    };
    let previous = read(&settings.control_socket)?;
    let mut r = if let Some(r) = previous.filter(|r| {
        matches!(r.phase.as_str(), "draining" | "copying")
            && serde_json::to_value(&r.request).ok() == serde_json::to_value(&request).ok()
    }) {
        if r.device_uuid != uuid || r.group != hex(&pool.id()) {
            return Err(Error::Conflict("resumed operation identity changed".into()));
        }
        r
    } else {
        Record {
            id: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .min(u64::MAX as u128) as u64,
            group: hex(&pool.id()),
            device_uuid: uuid,
            phase: "draining".into(),
            copied: 0,
            total: 0,
            attempts: 0,
            request,
            error: None,
        }
    };
    r.attempts += 1;
    if r.attempts > 3 {
        return Err(Error::ResourceExhausted(
            "interrupted operation retry limit reached".into(),
        ));
    }
    r.phase = "draining".into();
    r.error = None;
    persist(pool, &r)?;
    write(&settings.control_socket, &r)?;
    Ok(r)
}
pub fn execute(
    console: &super::config::Console,
    socket: &Path,
    pool: &pool::Pool,
    r: &mut Record,
) -> Result<()> {
    r.phase = "copying".into();
    write(socket, r)?;
    let started = Instant::now();
    let mut last = Instant::now() - Duration::from_secs(2);
    let request = r.request.clone();
    let mut progress = |copied: u64, total: u64| -> Result<()> {
        if started.elapsed() > Duration::from_secs(console.maintenance_timeout_seconds) {
            return Err(Error::ResourceExhausted(
                "maintenance deadline exceeded before activation".into(),
            ));
        }
        let expected =
            Duration::from_secs_f64(copied as f64 / console.copy_bytes_per_second as f64);
        if expected > started.elapsed() {
            std::thread::sleep((expected - started.elapsed()).min(Duration::from_secs(1)));
        }
        r.copied = copied;
        r.total = total;
        if last.elapsed() >= Duration::from_secs(1) || (copied == total && total > 0) {
            write(socket, r)?;
            last = Instant::now();
        }
        Ok(())
    };
    match &request {
        ControlRequest::ReplaceDevice {
            device,
            target,
            image_capacity,
        } => {
            pool.raw_store().maintenance(|m| {
                let _memory = m.reserve_memory(3 * 1024 * 1024)?;
                m.group()
                    .replace_device(*device, target, *image_capacity, &mut progress)
                    .map(|_| ())
            })?;
        }
        ControlRequest::RemoveDevice { device } => {
            pool::evacuation::remove(pool, *device, &mut progress)?;
        }
        ControlRequest::Restart => {}
        _ => return Err(Error::InvalidArgument("invalid maintenance request")),
    }
    r.phase = "restarting".into();
    write(socket, r)
}
pub fn ready(settings: &Settings, pool: &pool::Pool) -> Result<Option<ControlRequest>> {
    let Some(mut r) = read(&settings.control_socket)? else {
        return Ok(None);
    };
    if r.group != hex(&pool.id()) {
        return Err(Error::Conflict("journal belongs to another group".into()));
    }
    let stats = pool.stats()?;
    let done = match &r.request {
        ControlRequest::ReplaceDevice { device, target, .. } => stats
            .devices
            .iter()
            .any(|d| d.id == *device && d.path == *target),
        ControlRequest::RemoveDevice { device } => !stats.devices.iter().any(|d| d.id == *device),
        ControlRequest::Restart => r.phase == "restarting",
        _ => false,
    };
    if done
        && matches!(
            r.phase.as_str(),
            "draining" | "copying" | "restarting" | "failed"
        )
    {
        r.phase = "complete".into();
        r.error = None;
        persist(pool, &r)?;
        write(&settings.control_socket, &r)?;
        return Ok(None);
    }
    if r.phase == "failed" {
        persist(pool, &r)?;
    }
    if matches!(r.phase.as_str(), "draining" | "copying") && r.attempts >= 3 {
        r.phase = "failed".into();
        r.error = Some("interrupted operation retry limit reached".into());
        persist(pool, &r)?;
        write(&settings.control_socket, &r)?;
        return Ok(None);
    }
    if matches!(r.phase.as_str(), "draining" | "copying") && r.attempts < 3 {
        return Ok(Some(r.request));
    }
    Ok(None)
}
