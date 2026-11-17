use super::*;
use crate::telemetry::Stage;

impl Group {
    pub(super) fn measure<T>(
        &mut self,
        stage: Stage,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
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
    fn write_measured(&self, index: usize, offset: u64, bytes: &[u8]) -> Result<()> {
        let result = io::write(&self.devices[index].physical.file, offset, bytes);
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
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    pub(super) fn witness(&mut self, root: &[u8; PAGE_BYTES], generation: u64) -> Result<()> {
        self.witness_with_mode(root, generation, false)
    }
    pub(super) fn witness_with_mode(
        &mut self,
        root: &[u8; PAGE_BYTES],
        generation: u64,
        app_data: bool,
    ) -> Result<()> {
        let page = Witness {
            group: self.id(),
            generation,
            digest: *blake3::hash(root).as_bytes(),
        }
        .encode();
        for (index, offset) in format::WITNESS_OFFSETS.into_iter().enumerate() {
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
