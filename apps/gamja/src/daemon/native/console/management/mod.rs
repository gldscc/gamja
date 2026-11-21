use dashboard::{
    management::{Command, Manager, Outcome},
    model::CapacityAnalysis,
};
use model::{Error, Result};
use std::{
    path::PathBuf,
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering},
    },
};
pub(super) struct Native {
    pub store: Weak<volume::Store>,
    pub blob: Weak<pool::blob::NativeBlob>,
    pub pool: Weak<pool::Pool>,
    pub commands: tokio::sync::mpsc::Sender<super::super::control::Command>,
    pub candidates: Vec<PathBuf>,
    pub handoff: bool,
    pub socket: PathBuf,
}
impl Manager for Native {
    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let plan = super::super::placement::plan_bytes(bytes)?;
        serde_json::to_vec_pretty(&plan).map_err(|error| Error::Backend(Box::new(error)))
    }

    fn capabilities(&self) -> Vec<String> {
        let mut names = vec![
            "analyze",
            "grow",
            "drain",
            "restart",
            "remove",
            "plan_placement",
        ];
        if !self.candidates.is_empty() {
            names.push("join");
            names.push("replace");
        }
        if self.handoff {
            names.push("handoff");
        }
        names.into_iter().map(str::to_owned).collect()
    }
    fn history(&self) -> Vec<dashboard::model::Job> {
        let Ok(Some(record)) = super::super::operation::read(&self.socket) else {
            return Vec::new();
        };
        let state = if record.phase == "complete" {
            "complete"
        } else if record.phase == "failed" {
            "failed"
        } else {
            "running"
        };
        vec![dashboard::model::Job {
            id: record.id,
            updated_at_ms: record.id / 1_000_000,
            name: match record.request {
                super::super::control::ControlRequest::ReplaceDevice { .. } => "replace",
                super::super::control::ControlRequest::RemoveDevice { .. } => "remove",
                _ => "restart",
            }
            .into(),
            state: state.into(),
            progress: if record.total > 0 {
                Some((record.copied as f64 / record.total as f64).min(1.0))
            } else {
                None
            },
            detail: record.error.unwrap_or_else(|| {
                if record.total > 0 {
                    format!(
                        "{} · {} / {} bytes",
                        record.phase, record.copied, record.total
                    )
                } else {
                    record.phase
                }
            }),
        }]
    }
    fn candidates(&self) -> Vec<String> {
        self.candidates
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    }
    fn candidate_states(
        &self,
        group: [u8; 16],
        devices: &[dashboard::model::Device],
    ) -> Vec<dashboard::model::CandidateState> {
        use dashboard::model::CandidateState;
        self.candidates
            .iter()
            .map(|path| {
                if devices.iter().any(|d| {
                    d.path
                        .as_deref()
                        .is_some_and(|member| std::path::Path::new(member) == path)
                }) {
                    return CandidateState::ActiveMember;
                }
                super::membership::inventory::classify(path, Some(group), |id, uuid| {
                    devices
                        .iter()
                        .any(|d| d.id == id && d.uuid == super::super::control::hex(&uuid))
                })
            })
            .collect()
    }
    fn unapproved_devices(&self, devices: &[dashboard::model::Device]) -> Vec<String> {
        super::membership::inventory::discover(
            self.candidates.iter().map(PathBuf::as_path).chain(
                devices
                    .iter()
                    .filter_map(|device| device.path.as_deref())
                    .map(std::path::Path::new),
            ),
        )
    }
    fn execute(&self, command: Command, cancelled: &AtomicBool) -> Result<Outcome> {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("owner is draining".into()));
        }
        let store = self.store.upgrade().ok_or(Error::NotFound)?;
        let detail = match command {
            Command::Analyze => {
                let blob = self.blob.upgrade().ok_or(Error::NotFound)?;
                let stats = blob.stats_with_check(|| {
                    if cancelled.load(Ordering::Acquire) {
                        return Err(Error::ResourceExhausted(
                            "analysis cancelled during shutdown".into(),
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    Ok(())
                })?;
                let captured_at_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                return Ok(Outcome {
                    detail: format!("Catalog analyzed at generation {}", stats.generation),
                    analysis: Some(CapacityAnalysis {
                        allocated_extent_bytes: stats.space.allocated_extent_bytes,
                        reusable_extent_bytes: stats.space.reusable_extent_bytes,
                        unallocated_extent_bytes: stats.space.unallocated_extent_bytes,
                        reserved_bytes: stats.space.reserved_bytes,
                        captured_at_ms,
                        generation: stats.generation,
                        unique_logical_bytes: stats.logical_chunk_bytes,
                        stored_payload_bytes: stats.stored_chunk_bytes,
                        manifest_references: stats.manifest_references,
                        unique_chunks: stats.unique_chunks,
                        referenced_logical_bytes: stats.referenced_logical_bytes,
                        metadata_record_bytes: stats.metadata_record_bytes,
                    }),
                    submitted: false,
                });
            }
            Command::Grow { device, capacity } => {
                let generation = if let Some(capacity) = capacity {
                    store.grow_online_image(device, capacity)?
                } else {
                    store.grow_online_device(device)?
                };
                format!("Device {device} expanded; generation {generation}")
            }
            Command::Join {
                candidate,
                capacity,
            } => {
                let path = self
                    .candidates
                    .get(candidate)
                    .ok_or(Error::InvalidArgument("candidate is not configured"))?;
                super::membership::inventory::require_target(path, capacity.is_some(), false)?;
                let id = if let Some(capacity) = capacity {
                    if path.exists() {
                        return Err(Error::Conflict("image creation requires a new path".into()));
                    }
                    store.join_online_image(path, capacity)?
                } else {
                    store.join_online_blank_device(path)?
                };
                format!(
                    "Device {id} joined. Membership is recovered from the configured candidate list."
                )
            }
            Command::Restart | Command::Replace { .. } | Command::Remove { .. } => {
                let request = match command {
                    Command::Restart => super::super::control::ControlRequest::Restart,
                    Command::Replace {
                        device,
                        candidate,
                        capacity,
                    } => super::super::control::ControlRequest::ReplaceDevice {
                        device,
                        target: self
                            .candidates
                            .get(candidate)
                            .ok_or(Error::InvalidArgument(
                                "replacement candidate is not approved",
                            ))?
                            .clone(),
                        image_capacity: capacity,
                    },
                    Command::Remove { device } => {
                        super::super::control::ControlRequest::RemoveDevice { device }
                    }
                    _ => unreachable!(),
                };
                match &request {
                    super::super::control::ControlRequest::RemoveDevice { device } => {
                        if *device == 0 {
                            return Err(Error::InvalidArgument(
                                "control member requires replacement",
                            ));
                        }
                        if !store.stats()?.devices.iter().any(|d| d.id == *device) {
                            return Err(Error::NotFound);
                        }
                    }
                    super::super::control::ControlRequest::ReplaceDevice {
                        device,
                        target,
                        image_capacity,
                    } => {
                        self.pool
                            .upgrade()
                            .ok_or(Error::NotFound)?
                            .validate_device_replacement(*device)?;
                        let stats = store.stats()?;
                        let source = stats
                            .devices
                            .iter()
                            .find(|d| d.id == *device)
                            .ok_or(Error::NotFound)?;
                        if stats.devices.iter().any(|d| d.path == *target) {
                            return Err(Error::Conflict(
                                "replacement target is already a member".into(),
                            ));
                        }
                        if image_capacity.is_some_and(|n| {
                            n < source.capacity || !volume::format::capacity_valid(n)
                        }) {
                            return Err(Error::InvalidArgument(
                                "target capacity is too small or unaligned",
                            ));
                        }
                        super::membership::inventory::require_target(
                            target,
                            image_capacity.is_some(),
                            true,
                        )?;
                    }
                    _ => {}
                }
                if super::super::control::handoff_path(&self.socket).exists() {
                    return Err(Error::Conflict(
                        "consume the prior handoff file first".into(),
                    ));
                }
                let (reply, _) = tokio::sync::oneshot::channel();
                self.commands
                    .try_send(super::super::control::Command { request, reply })
                    .map_err(|_| Error::ResourceExhausted("owner control unavailable".into()))?;
                return Ok(Outcome{detail:"Owner replacement requested. The console reconnects after durable maintenance and automatic restart.".into(),submitted:true,..Outcome::default()});
            }
            Command::Drain | Command::Handoff => {
                let handoff = matches!(command, Command::Handoff);
                if handoff && !self.handoff {
                    return Err(Error::InvalidArgument("NFS export is required for handoff"));
                }
                if handoff && super::super::control::handoff_path(&self.socket).exists() {
                    return Err(Error::Conflict(
                        "consume the previous handoff token file first".into(),
                    ));
                }
                let (reply, _) = tokio::sync::oneshot::channel();
                self.commands
                    .try_send(super::super::control::Command {
                        request: if handoff {
                            super::super::control::ControlRequest::HandoffToFile
                        } else {
                            super::super::control::ControlRequest::Drain
                        },
                        reply,
                    })
                    .map_err(|_| {
                        Error::ResourceExhausted("owner control is busy or unavailable".into())
                    })?;
                return Ok(Outcome {
                    detail: if handoff {
                        format!(
                            "Handoff requested. After successful shutdown, read {}",
                            super::super::control::handoff_path(&self.socket).display()
                        )
                    } else {
                        "Drain requested. Verify owner termination before replacement.".into()
                    },
                    submitted: true,
                    ..Outcome::default()
                });
            }
        };
        Ok(Outcome {
            detail,
            ..Outcome::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{config::Settings, control::ControlRequest, operation};
    use super::*;
    use std::sync::Arc;

    #[test]
    fn bound_files_control_replacement_stops_before_enqueue_or_intent() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let image = directory.path().join("pool.img");
        let configuration = directory.path().join("native.toml");
        std::fs::write(
            &configuration,
            r#"
devices = ["pool.img"]
control_socket = "run/native.sock"
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
[console]
join_candidates = ["replacement.img"]
"#,
        )?;
        let limits = volume::Limits::default();
        let dataset = model::DatasetId(7);
        let before = pool::Pool::create_image(&image, 64 << 20, limits.clone())?;
        before.filesystem(dataset, true)?;
        drop(before);
        pool::Pool::provision_files_journal(std::slice::from_ref(&image), limits.clone(), dataset)?;
        let pool = Arc::new(pool::Pool::open(&[image], limits)?);
        let settings = Settings::read_with_env(&configuration, [])?;
        let target = settings.console.join_candidates[0].clone();
        let generation = pool.raw_store().generation()?;
        let (commands, mut receiver) = tokio::sync::mpsc::channel(1);
        let console = Native {
            store: Arc::downgrade(&pool.raw_store()),
            blob: Arc::downgrade(&pool.blob()),
            pool: Arc::downgrade(&pool),
            candidates: settings.console.join_candidates.clone(),
            handoff: false,
            socket: settings.control_socket.clone(),
            commands,
        };
        let conflict = "Files journal sidecar must be relocated with the control member";
        assert!(
            matches!(console.execute(Command::Replace { device: 0, candidate: 0, capacity: Some(64 << 20) }, &AtomicBool::new(false)), Err(Error::Conflict(message)) if message == conflict)
        );
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        let request = ControlRequest::ReplaceDevice {
            device: 0,
            target: target.clone(),
            image_capacity: Some(64 << 20),
        };
        assert!(
            matches!(operation::begin(&settings, &pool, request), Err(Error::Conflict(message)) if message == conflict)
        );
        assert!(operation::read(&settings.control_socket)?.is_none());
        assert_eq!(pool.raw_store().generation()?, generation);
        assert!(!target.exists());
        Ok(())
    }
}
