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

    fn source_member(
        &self,
        pool: &pool::Pool,
        device: u32,
    ) -> Result<Option<volume::device::DeviceStats>> {
        let member = pool
            .stats()?
            .devices
            .into_iter()
            .find(|member| member.id == device);
        if let Some(member) = &member
            && self.device_uuid.as_deref() != Some(hex(&member.uuid).as_str())
        {
            return Err(Error::Conflict(
                "administrative operation source identity changed".into(),
            ));
        }
        Ok(member)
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
    load_intent(&settings.control_socket, pool).map(|_| ())
}

fn load_intent(socket: &Path, pool: &pool::Pool) -> Result<Option<Record>> {
    let Some(bytes) = pool.raw_store().get(RAW_KEY)? else {
        return read(socket);
    };
    let record: Record = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Corruption("invalid raw operation intent".into()))?;
    record.validate()?;
    if record.group != hex(&pool.id()) {
        return Err(Error::Conflict("raw operation group mismatch".into()));
    }
    // Progress belongs to one durable attempt. An older private copy cannot reset retries.
    if let Ok(Some(cached)) = read(socket)
        && cached.id == record.id
        && cached.group == record.group
        && cached.device_uuid == record.device_uuid
        && cached.attempts == record.attempts
        && serde_json::to_value(&cached.request).ok() == serde_json::to_value(&record.request).ok()
        && (!(record.phase == "complete" || record.phase == "failed")
            || cached.phase == record.phase)
        && !(record.phase == "draining" && cached.phase == "complete")
    {
        return Ok(Some(cached));
    }
    write(socket, &record)?;
    Ok(Some(record))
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
fn preflight_source(
    settings: &Settings,
    pool: &pool::Pool,
    request: &ControlRequest,
) -> Result<Option<String>> {
    let (device, target) = match request {
        ControlRequest::ReplaceDevice { device, target, .. } => {
            pool.validate_device_replacement(*device)?;
            if !settings.console.join_candidates.contains(target) {
                return Err(Error::InvalidArgument("replacement path is not approved"));
            }
            (Some(*device), Some(target))
        }
        ControlRequest::RemoveDevice { device } => {
            if *device == 0 {
                return Err(Error::InvalidArgument("control member must be replaced"));
            }
            (Some(*device), None)
        }
        ControlRequest::Restart => (None, None),
        _ => return Err(Error::InvalidArgument("not an automatic owner operation")),
    };
    let uuid = match device {
        Some(device) => {
            let stats = pool.stats()?;
            let source = stats
                .devices
                .iter()
                .find(|member| member.id == device)
                .ok_or(Error::NotFound)?;
            if target
                .is_some_and(|target| stats.devices.iter().any(|member| member.path == *target))
            {
                return Err(Error::Conflict(
                    "replacement target is already a member".into(),
                ));
            }
            Some(hex(&source.uuid))
        }
        None => None,
    };
    if super::control::handoff_path(&settings.control_socket).exists() {
        return Err(Error::Conflict(
            "consume the previous handoff file first".into(),
        ));
    }
    Ok(uuid)
}
pub fn begin(settings: &Settings, pool: &pool::Pool, request: ControlRequest) -> Result<Record> {
    let uuid = preflight_source(settings, pool, &request)?;
    let previous = load_intent(&settings.control_socket, pool)?;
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
    if r.group != hex(&pool.id()) {
        return Err(Error::Conflict("journal belongs to another group".into()));
    }
    let device = match &r.request {
        ControlRequest::ReplaceDevice { device, .. } => {
            pool.validate_device_replacement(*device)?;
            Some(*device)
        }
        ControlRequest::RemoveDevice { device } => Some(*device),
        ControlRequest::Restart => None,
        _ => return Err(Error::InvalidArgument("invalid maintenance request")),
    };
    if let Some(device) = device {
        r.source_member(pool, device)?.ok_or(Error::NotFound)?;
    }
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
            pool.replace_device(*device, target, *image_capacity, &mut progress)?;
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
    let Some(mut r) = load_intent(&settings.control_socket, pool)? else {
        return Ok(None);
    };
    if r.group != hex(&pool.id()) {
        return Err(Error::Conflict("journal belongs to another group".into()));
    }
    if r.phase == "complete" {
        return Ok(None);
    }
    let done = match &r.request {
        ControlRequest::ReplaceDevice { device, target, .. } => r
            .source_member(pool, *device)?
            .is_some_and(|member| member.path == *target),
        ControlRequest::RemoveDevice { device } => r.source_member(pool, *device)?.is_none(),
        ControlRequest::Restart => r.phase == "restarting",
        _ => false,
    };
    if done {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_paths_and_mismatched_source_uuids_cannot_publish_operation_progress() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let base = directory.path().canonicalize()?;
        let image = base.join("pool.img");
        let approval = base.join("approval");
        let pool = pool::Pool::create_image_with_approval(
            &image,
            16 << 20,
            Some(&approval),
            volume::Limits::default(),
        )?;
        let configuration = base.join("native.toml");
        fs::write(
            &configuration,
            r#"
devices = ["pool.img"]
approval_directory = "approval"
control_socket = "run/native.sock"
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
[console]
join_candidates = ["pool.img"]
"#,
        )?;
        let settings = Settings::read_with_env(&configuration, [])?;
        let socket = &settings.control_socket;
        let request = ControlRequest::ReplaceDevice {
            device: 0,
            target: image,
            image_capacity: Some(16 << 20),
        };
        let store = pool.raw_store();
        let generation = store.generation()?;
        assert!(
            matches!(begin(&settings, &pool, request.clone()), Err(Error::Conflict(message)) if message == "replacement target is already a member")
        );
        assert!(store.get(RAW_KEY)?.is_none());
        assert!(!path(socket).exists());
        assert_eq!(store.generation()?, generation);

        let mut uuid = pool.stats()?.devices[0].uuid;
        uuid[0] ^= 1;
        let mut intent = Record {
            id: 1,
            group: hex(&pool.id()),
            device_uuid: Some(hex(&uuid)),
            phase: "failed".into(),
            copied: 0,
            total: 0,
            attempts: 1,
            request,
            error: None,
        };
        persist(&pool, &intent)?;
        write(socket, &intent)?;
        let raw = store.get(RAW_KEY)?;
        let private = fs::read(path(socket))?;
        let generation = store.generation()?;
        assert!(
            matches!(ready(&settings, &pool), Err(Error::Conflict(message)) if message == "administrative operation source identity changed")
        );
        assert_eq!(store.generation()?, generation);
        assert_eq!(store.get(RAW_KEY)?.as_deref(), raw.as_deref());
        let drained_generation = pool.drain(Duration::from_secs(2))?;
        assert!(
            matches!(execute(&settings.console, socket, &pool, &mut intent), Err(Error::Conflict(message)) if message == "administrative operation source identity changed")
        );
        assert_eq!(intent.phase, "failed");
        assert_eq!(fs::read(path(socket))?, private);
        assert_eq!(store.generation()?, drained_generation);
        Ok(())
    }

    #[test]
    fn durable_attempt_governs_live_and_reopened_retries() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let base = directory.path().canonicalize()?;
        let image = base.join("pool.img");
        let approval = base.join("approval");
        let pool = pool::Pool::create_image_with_approval(
            &image,
            16 << 20,
            Some(&approval),
            volume::Limits::default(),
        )?;
        let configuration = base.join("native.toml");
        fs::write(
            &configuration,
            r#"
devices = ["pool.img"]
approval_directory = "approval"
control_socket = "run/native.sock"
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
[console]
join_candidates = ["replacement.img"]
"#,
        )?;
        let settings = Settings::read_with_env(&configuration, [])?;
        let socket = &settings.control_socket;
        let request = ControlRequest::ReplaceDevice {
            device: 0,
            target: settings.console.join_candidates[0].clone(),
            image_capacity: Some(16 << 20),
        };
        let durable = Record {
            id: 1,
            group: hex(&pool.id()),
            device_uuid: Some(hex(&pool.stats()?.devices[0].uuid)),
            phase: "draining".into(),
            copied: 0,
            total: 0,
            attempts: 3,
            request: request.clone(),
            error: None,
        };
        persist(&pool, &durable)?;
        let progress = Record {
            phase: "copying".into(),
            copied: 16,
            total: 64,
            ..durable.clone()
        };
        let stale = Record {
            attempts: 2,
            ..progress.clone()
        };
        write(socket, &stale)?;
        recover_journal(&settings, &pool)?;
        let recovered = read(socket)?.unwrap();
        assert_eq!(recovered.attempts, 3);
        assert_eq!(recovered.phase, "draining");
        assert_eq!(recovered.copied, 0);

        write(socket, &progress)?;
        recover_journal(&settings, &pool)?;
        let recovered = read(socket)?.unwrap();
        assert_eq!(recovered.phase, "copying");
        assert_eq!((recovered.copied, recovered.total), (16, 64));

        let mut different = progress;
        if let ControlRequest::ReplaceDevice { target, .. } = &mut different.request {
            *target = directory.path().join("different.img");
        }
        write(socket, &different)?;
        recover_journal(&settings, &pool)?;
        let recovered = read(socket)?.unwrap();
        assert_eq!(
            serde_json::to_value(&recovered.request).ok(),
            serde_json::to_value(&request).ok()
        );
        assert_eq!(recovered.copied, 0);

        // The control loop can keep running after a failed attempt to replace its cache.
        write(socket, &stale)?;
        assert!(matches!(
            begin(&settings, &pool, request),
            Err(Error::ResourceExhausted(message)) if message == "interrupted operation retry limit reached"
        ));
        assert_eq!(read(socket)?.unwrap().attempts, 3);

        write(socket, &stale)?;
        assert!(ready(&settings, &pool)?.is_none());
        let terminal = read(socket)?.unwrap();
        assert_eq!(terminal.attempts, 3);
        assert_eq!(terminal.phase, "failed");
        Ok(())
    }
}
