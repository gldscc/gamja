use super::*;
use crate::telemetry::Stage;

impl Group {
    pub(super) fn measure<T>(
        &mut self,
        stage: Stage,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let operation =
            |group: &mut Self| super::queue::observe_commit_stage(stage, || operation(group));
        if self.commit_metrics.is_none() {
            return operation(self);
        }
        let started = std::time::Instant::now();
        let result = operation(self);
        if let Some(metrics) = &self.commit_metrics {
            metrics.observe(stage, started.elapsed(), result.is_err());
        }
        result
    }
    fn write_measured(&mut self, index: usize, offset: u64, bytes: &[u8]) -> Result<()> {
        let device = &mut self.devices[index];
        device.needs_flush = true;
        let result = io::write(&device.physical.file, offset, bytes);
        if let Some(metrics) = &self.commit_metrics {
            metrics.write(bytes.len(), result.is_err());
        }
        result
    }
    pub fn id(&self) -> [u8; 16] {
        self.committed.group
    }
    pub fn generation(&self) -> u64 {
        self.committed.generation
    }
    pub fn root(&self) -> Option<Address> {
        self.committed.app_root
    }
    pub fn is_fenced(&self) -> bool {
        self.poisoned
    }
    pub fn inject_fault(&mut self, fault: Option<FaultInjection>) -> Result<()> {
        if fault.is_some_and(|f| {
            f.event == 0 || matches!(f.action,FaultAction::Tear{bytes}if bytes>=PAGE_BYTES)
        }) {
            return Err(Error::InvalidArgument("invalid fault injection"));
        }
        self.fault = fault;
        self.events = 0;
        Ok(())
    }
    pub fn io_events(&self) -> usize {
        self.events
    }

    pub(super) fn healthy(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::OutcomeUnknown(
                "device group fenced after I/O failure; reopen before mutation or new snapshots"
                    .into(),
            ))
        } else {
            Ok(())
        }
    }
    pub(super) fn event(&mut self) -> Option<FaultAction> {
        self.events += 1;
        if self.fault.is_some_and(|f| f.event == self.events) {
            self.fault.take().map(|f| f.action)
        } else {
            None
        }
    }
    pub(super) fn write_page(
        &mut self,
        index: usize,
        offset: u64,
        page: &[u8; PAGE_BYTES],
    ) -> Result<()> {
        let action = self.event();
        let result = if matches!(action, Some(FaultAction::FailBefore)) {
            Err(injected())
        } else if let Some(FaultAction::Tear { bytes }) = action {
            self.write_measured(index, offset, &page[..bytes])
                .and_then(|_| Err(injected()))
        } else {
            self.write_measured(index, offset, page).and_then(|_| {
                if matches!(action, Some(FaultAction::FailAfter)) {
                    Err(injected())
                } else {
                    Ok(())
                }
            })
        };
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    /// Coalesce complete payload pages without allocating an intermediate buffer.
    /// Fault injection retains the existing page-by-page event boundaries.
    pub(super) fn write_pages(&mut self, index: usize, offset: u64, bytes: &[u8]) -> Result<()> {
        debug_assert_eq!(offset % PAGE_BYTES as u64, 0);
        debug_assert_eq!(bytes.len() % PAGE_BYTES, 0);
        if self.fault.is_some() {
            for (n, page) in bytes.as_chunks::<PAGE_BYTES>().0.iter().enumerate() {
                self.write_page(index, offset + (n * PAGE_BYTES) as u64, page)?;
            }
            return Ok(());
        }
        self.events += bytes.len() / PAGE_BYTES;
        let result = self.write_measured(index, offset, bytes);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    pub(super) fn flush(&mut self, index: usize) -> Result<()> {
        self.flush_with_mode(index, false)
    }
    pub(super) fn flush_with_mode(&mut self, index: usize, app_data: bool) -> Result<()> {
        let action = self.event();
        let result = if matches!(
            action,
            Some(FaultAction::FailBefore | FaultAction::Tear { .. })
        ) {
            Err(injected())
        } else {
            let physical = &self.devices[index].physical;
            let data_only = cfg!(target_os = "linux") && physical.image && app_data;
            let sync = if data_only {
                // Required allocation/size metadata remains covered; image timestamps are not data.
                physical.file.sync_data()
            } else {
                physical.file.sync_all()
            };
            if let Some(metrics) = &self.commit_metrics {
                metrics.flush(data_only, sync.is_err());
            }
            sync.map_err(Error::from).and_then(|_| {
                if matches!(action, Some(FaultAction::FailAfter)) {
                    Err(injected())
                } else {
                    Ok(())
                }
            })
        };
        if result.is_ok() {
            self.devices[index].needs_flush = false;
        } else {
            self.poisoned = true;
        }
        result
    }
    pub(super) fn write_witness_pair(
        &mut self,
        witness: &Witness,
        slot: usize,
        app_data: bool,
    ) -> Result<()> {
        let page = witness.encode();
        let header = &self.devices[0].header;
        let offsets = header.witness_offsets(slot);
        if header.banked_witnesses {
            let [first, second] = offsets;
            let physical = &self.devices[0].physical;
            if cfg!(target_os = "linux")
                && app_data
                && physical.image
                && self.fault.is_none()
                && physical.file.max_transfer() >= 2 * PAGE_BYTES
            {
                return self.measure(Stage::WitnessB, |group| {
                    // Preserve the logical event count used by the injected page path.
                    group.events += 3;
                    let result = super::frame_io::write_durable(
                        &group.devices[0].physical.file,
                        first,
                        [page.as_slice(); 2].into_iter(),
                    );
                    if let Some(metrics) = &group.commit_metrics {
                        metrics.write(2 * PAGE_BYTES, result.is_err());
                    }
                    result.map_err(Error::from)
                });
            }
            self.measure(Stage::WitnessA, |group| group.write_page(0, first, &page))?;
            return self.measure(Stage::WitnessB, |group| {
                group.write_page(0, second, &page)?;
                group.flush_with_mode(0, app_data)
            });
        }
        for (index, offset) in offsets.into_iter().enumerate() {
            self.measure(
                if index == 0 {
                    Stage::WitnessA
                } else {
                    Stage::WitnessB
                },
                |group| {
                    group.write_page(0, offset, &page)?;
                    group.flush_with_mode(0, app_data)
                },
            )?;
        }
        Ok(())
    }
    pub(super) fn flush_pending(&mut self) -> Result<()> {
        if let Some(pending) = self.pending.take() {
            self.write_page(pending.device, pending.offset, &pending.bytes)?;
            self.finish_allocation(pending.device, pending.offset + PAGE_BYTES as u64);
        }
        Ok(())
    }
}
