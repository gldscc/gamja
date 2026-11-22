//! Experimental bounded layout. One stable body may look ahead of the approved prefix.
use super::*;

const MAGIC: &[u8; 8] = b"GJPIPE01";
const GROUP_MAGIC: &[u8; 8] = b"GJPIPE02";
const COMPACT_MAGIC: &[u8; 8] = b"GJPIPE03";

struct PipelineFiles {
    file: IoFile,
    proof: ProofIo,
}

#[derive(Clone)]
struct PipelineRead {
    files: Arc<PipelineFiles>,
    identity: Identity,
    owner: u64,
    grouped: bool,
}

pub struct PipelineShard {
    store: Arc<Store>,
    read: PipelineRead,
    committed: u64,
    checkpoints: Arc<PipelineCheckpoints>,
    reuse_cut: u64,
    pending: Option<Staged>,
}

#[cfg(feature = "journal-pipeline-experiment")]
pub(super) struct PipelineReuseReader {
    read: PipelineRead,
    checkpoints: Arc<PipelineCheckpoints>,
    floor: u64,
    end: u64,
}

#[cfg(feature = "journal-pipeline-experiment")]
impl PipelineReuseReader {
    pub(super) fn retained_record(&self, sequence: u64) -> Result<Record> {
        self.checkpoints.healthy()?;
        self.read
            .retained_record(&self.checkpoints.store, self.floor, self.end, sequence)
    }

    pub(super) fn read_payload(&self, extent: Extent, output: &mut Page) -> Result<()> {
        self.checkpoints.healthy()?;
        let _view = self.checkpoints.store.admit(Kind::View)?;
        self.read
            .check_payload_sequence(extent, self.floor, self.end)?;
        self.read.read_payload(extent, output)
    }
}

pub(super) struct PipelineCheckpoints {
    store: Arc<Store>,
    identity: Identity,
    grouped: bool,
    turn: Mutex<()>,
    sequence: AtomicU64,
    fenced: AtomicBool,
    _lease: MemoryLease,
}

impl PipelineCheckpoints {
    fn sequence(&self) -> u64 {
        self.sequence.load(Ordering::Acquire)
    }

    pub(super) fn lock(&self) -> Result<MutexGuard<'_, ()>> {
        self.turn
            .lock()
            .map_err(|_| corrupt("pipeline checkpoint turn is poisoned"))
    }

    fn healthy(&self) -> Result<()> {
        if self.fenced.load(Ordering::Acquire) || self.store.is_fenced() {
            return Err(Error::OutcomeUnknown(
                "pipeline journal is fenced; reopen".into(),
            ));
        }
        Ok(())
    }

    fn validate(
        &self,
        start: Cursor,
        read: impl FnOnce(&[u8]) -> Result<Option<crate::Value>>,
    ) -> Result<()> {
        if PipelineShard::read_checkpoint(
            self.identity,
            read,
            "pipeline checkpoint binding disappeared",
        )? != start
        {
            return Err(corrupt(
                "durable pipeline checkpoint and local cut disagree",
            ));
        }
        Ok(())
    }

    fn finish(&self, cut: Cursor, commit: Result<u64>) -> Result<()> {
        if let Err(error) = commit {
            if self.store.is_fenced() || !matches!(error, Error::ResourceExhausted(_)) {
                self.fenced.store(true, Ordering::Release);
            }
            return Err(error);
        }
        self.sequence.store(cut.sequence, Ordering::Release);
        Ok(())
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn checkpoint_background<'a>(
        &self,
        start: Cursor,
        cut: Cursor,
        references: impl ExactSizeIterator<Item = crate::tree::Mutation<'a>>,
    ) -> Result<usize> {
        use model::io::trace;

        let sample = trace::joint_cow_probe_enabled().then(|| {
            let pressure = self.store.try_member_durable_pressure();
            (trace::monotonic_ns(), pressure)
        });
        let mut skipped = "none";
        let result = (|| {
            let _turn = match self.turn.try_lock() {
                Ok(turn) => turn,
                Err(std::sync::TryLockError::WouldBlock) => {
                    skipped = "turn_busy";
                    return Ok(0);
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(corrupt("pipeline checkpoint turn is poisoned"));
                }
            };
            self.healthy()?;
            if self.sequence() != start.sequence {
                skipped = "stale";
                return Ok(0);
            }
            self.commit_sorted(start, cut, references, true)
        })();
        if let Some((sample_ns, sample)) = sample {
            let (pressure, active, waiting) = match sample {
                Ok((active, waiting)) => ("observed", u8::from(active), u8::from(waiting)),
                Err(reason) => (reason, 0, 0),
            };
            let outcome = match &result {
                Ok(0) => skipped,
                Ok(_) => "committed",
                Err(Error::ResourceExhausted(_)) => "resource_exhausted",
                Err(_) => "error",
            };
            let done_ns = trace::monotonic_ns();
            eprintln!(
                "block_pipeline_checkpoint_pressure pid={} pool={:032x} incarnation={:032x} start={} cut={} sample_ns={sample_ns} done_ns={done_ns} pressure={pressure} active={active} waiting={waiting} outcome={outcome}",
                std::process::id(),
                u128::from_be_bytes(self.store.id()),
                u128::from_be_bytes(self.identity.incarnation),
                start.sequence,
                cut.sequence,
            );
        }
        result
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    fn commit_sorted<'a>(
        &self,
        start: Cursor,
        cut: Cursor,
        references: impl ExactSizeIterator<Item = crate::tree::Mutation<'a>>,
        background: bool,
    ) -> Result<usize> {
        let pending = cut.sequence - start.sequence;
        if pending > SLOTS
            || references.len() > pending as usize * PipelineShard::max_payload_pages(self.grouped)
        {
            return Err(corrupt(
                "sorted pipeline checkpoint exceeds its live window",
            ));
        }
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let key = self.identity.checkpoint_key();
        let (cursor, length) = self.identity.encode_cursor(cut);
        let mut edits = [crate::tree::Mutation {
            key: &[],
            value: None,
        }; SLOTS as usize * 2 + 1];
        let count = references.len() + 1;
        edits[0] = crate::tree::Mutation {
            key: &key,
            value: Some(&cursor[..length]),
        };
        for (edit, reference) in edits[1..count].iter_mut().zip(references) {
            *edit = reference;
        }
        let mut probe = CheckpointWriterProbe::start(self, start, cut, background);
        let tx = if background {
            self.store.begin_write()?
        } else {
            self.store.begin_write_wait(Duration::from_secs(2))?
        };
        if let Some(probe) = &mut probe {
            probe.writer_ns = model::io::trace::monotonic_ns();
            probe.commit_ns = probe.writer_ns;
        }
        let mut validated = false;
        let commit = JournalPhase::BlockCheckpoint.observe_store(|| {
            tx.commit_sorted_with_check(&edits[..count], |read| {
                self.validate(start, read)?;
                validated = true;
                Ok(())
            })
        });
        let result = match commit {
            Err(error) if !validated => Err(error),
            commit => self.finish(cut, commit).map(|()| pending as usize),
        };
        if let Some(probe) = &mut probe {
            probe.ok = result.is_ok();
        }
        result
    }
}

struct Pending {
    record: Record,
    reply_memory: MemoryLease,
    _working: MemoryLease,
}

struct Staged {
    body: Pending,
    permit: Permit,
}

struct CheckpointWriterProbe {
    pool: u128,
    incarnation: u128,
    background: bool,
    start: u64,
    cut: u64,
    writer_request_ns: u64,
    writer_ns: u64,
    commit_ns: u64,
    ok: bool,
}

impl CheckpointWriterProbe {
    fn start(
        shard: &PipelineCheckpoints,
        start: Cursor,
        cut: Cursor,
        background: bool,
    ) -> Option<Self> {
        (shard.grouped && model::io::trace::joint_cow_probe_enabled()).then(|| Self {
            pool: u128::from_be_bytes(shard.store.id()),
            incarnation: u128::from_be_bytes(shard.identity.incarnation),
            background,
            start: start.sequence,
            cut: cut.sequence,
            writer_request_ns: model::io::trace::monotonic_ns(),
            writer_ns: 0,
            commit_ns: 0,
            ok: false,
        })
    }
}

impl Drop for CheckpointWriterProbe {
    fn drop(&mut self) {
        let done_ns = model::io::trace::monotonic_ns();
        eprintln!(
            "block_pipeline_checkpoint_writer pid={} pool={:032x} incarnation={:032x} background={} start={} cut={} writer_request_ns={} writer_ns={} commit_ns={} done_ns={done_ns} ok={}",
            std::process::id(),
            self.pool,
            self.incarnation,
            u8::from(self.background),
            self.start,
            self.cut,
            self.writer_request_ns,
            self.writer_ns,
            self.commit_ns,
            u8::from(self.ok),
        );
    }
}

#[cfg(feature = "journal-pipeline-experiment")]
pub(super) struct ReuseCheck {
    identity: Identity,
    checkpoint: Cursor,
}

#[cfg(feature = "journal-pipeline-experiment")]
impl ReuseCheck {
    pub(super) fn validate(
        &self,
        read: impl FnOnce(&[u8]) -> Result<Option<crate::Value>>,
    ) -> Result<()> {
        if PipelineShard::read_checkpoint(
            self.identity,
            read,
            "pipeline checkpoint binding disappeared",
        )? != self.checkpoint
        {
            return Err(corrupt("pipeline reuse and durable cut disagree"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct PayloadLayout {
    incarnation: [u8; 16],
    record_bytes: u64,
    proof_offset: u64,
}

impl PayloadLayout {
    pub(super) fn sequence(&self, extent: Extent) -> Result<u64> {
        if extent.incarnation != self.incarnation
            || extent.bytes != HEADER
            || extent.offset < HEADER
            || (extent.offset - HEADER) % self.record_bytes >= self.proof_offset
            || !extent.offset.is_multiple_of(HEADER)
        {
            return Err(Error::InvalidArgument(
                "pipeline extent identity or alignment differs",
            ));
        }
        Ok(1 + (extent.offset - HEADER) / self.record_bytes)
    }
}

impl PipelineRead {
    fn cursor(&self, sequence: u64) -> Result<Cursor> {
        let tail = sequence
            .checked_mul(PipelineShard::record_bytes(self.grouped))
            .and_then(|bytes| bytes.checked_add(HEADER))
            .filter(|&bytes| bytes <= i64::MAX as u64)
            .ok_or_else(|| Error::ResourceExhausted("pipeline sequence exhausted".into()))?;
        Ok(Cursor {
            sequence,
            tails: [tail, HEADER],
        })
    }

    fn physical_offset(&self, logical: u64) -> u64 {
        HEADER + (logical - HEADER) % (self.identity.capacity - HEADER)
    }

    fn read_record_after(&self, sequence: u64, minimum: u64) -> Result<Option<Record>> {
        let cut = self.cursor(sequence)?;
        let offset = cut.tails[0] - PipelineShard::record_bytes(self.grouped);
        let proof = self.physical_offset(offset) + self.proof_offset();
        let logical = PipelineShard::logical_identity(self.identity);
        let Some(mut record) =
            self.files
                .proof
                .read(&self.files.file, proof, logical, self.owner, minimum)?
        else {
            return Ok(None);
        };
        if record.sequence() != sequence
            || record.offset != offset
            || (record.bytes != HEADER && record.bytes != self.proof_offset())
            || record.framed
        {
            return Err(corrupt("pipeline approval range or sequence differs"));
        }
        record.cut = cut;
        Ok(Some(record))
    }

    fn payload_layout(&self) -> PayloadLayout {
        PayloadLayout {
            incarnation: self.identity.incarnation,
            record_bytes: PipelineShard::record_bytes(self.grouped),
            proof_offset: self.proof_offset(),
        }
    }

    fn proof_offset(&self) -> u64 {
        PipelineShard::max_payload_pages(self.grouped) as u64 * HEADER
    }

    fn check_payload_sequence(&self, extent: Extent, floor: u64, end: u64) -> Result<u64> {
        let sequence = self.payload_layout().sequence(extent)?;
        if !(floor < sequence && sequence <= end) {
            return Err(Error::InvalidArgument(
                "pipeline extent is outside the live ring",
            ));
        }
        Ok(sequence)
    }

    fn read_payload(&self, extent: Extent, output: &mut Page) -> Result<()> {
        self.files
            .file
            .read_exact_at(output, self.physical_offset(extent.offset))?;
        if *blake3::hash(output).as_bytes() != extent.hash {
            return Err(corrupt("pipeline payload digest differs"));
        }
        Ok(())
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    fn retained_record(
        &self,
        store: &Store,
        floor: u64,
        end: u64,
        sequence: u64,
    ) -> Result<Record> {
        if !(floor < sequence && sequence <= end) {
            return Err(Error::InvalidArgument(
                "pipeline proof is outside the retained checkpoint prefix",
            ));
        }
        let _view = store.admit(Kind::View)?;
        let _memory = store.reserve_memory(BUFFER_CHARGE)?;
        self.read_record_after(sequence, floor)?
            .ok_or_else(|| corrupt("retained pipeline approval is missing"))
    }
}

impl PipelineShard {
    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) const CHECKPOINT_COST: crate::budget::WriteCost = crate::budget::WriteCost {
        operations: 2,
        bytes: 2 * 20 + 32,
    };

    pub fn create(directory: &Path, store: Arc<Store>, shard: u16, records: u64) -> Result<Self> {
        Self::create_layout(directory, store, shard, records, MAGIC)
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub fn create_grouped(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        records: u64,
    ) -> Result<Self> {
        Self::create_layout(directory, store, shard, records, GROUP_MAGIC)
    }

    /// Use the largest whole-slot file within the byte limit, including its header.
    #[cfg(feature = "journal-pipeline-experiment")]
    pub fn create_bounded(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        max_file_bytes: u64,
        grouped: bool,
    ) -> Result<Self> {
        let records = max_file_bytes.saturating_sub(HEADER) / Self::record_bytes(grouped);
        Self::create_layout(
            directory,
            store,
            shard,
            records,
            if grouped { COMPACT_MAGIC } else { MAGIC },
        )
    }

    fn create_layout(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        records: u64,
        magic: &[u8; 8],
    ) -> Result<Self> {
        let grouped = magic != MAGIC;
        let capacity = records
            .checked_mul(Self::record_bytes(grouped))
            .and_then(|bytes| bytes.checked_add(HEADER))
            .filter(|&bytes| bytes > HEADER && bytes <= i64::MAX as u64)
            .ok_or(Error::InvalidArgument("invalid pipeline capacity"))?;
        let mut incarnation = [0; 16];
        getrandom::fill(&mut incarnation)
            .map_err(|error| Error::Io(std::io::Error::other(error.to_string())))?;
        let identity = Identity {
            pool: store.id(),
            incarnation,
            shard,
            capacity,
        };
        let key = identity.checkpoint_key();
        if store.get(&key)?.is_some() {
            return Err(Error::Conflict(
                "Pool already has this shard binding".into(),
            ));
        }
        let _memory = store.reserve_memory(BUFFER_CHARGE)?;
        fs::create_dir(directory)?;
        let io_directory = IoFile::new(File::open(directory)?);
        store.attach_journal_io_file(&io_directory)?;
        let path = directory.join("pipeline");
        let file = open_file(&path, true, &io_directory)?;
        lock(&file)?;
        file.set_len(capacity)?;
        let magic = if magic == COMPACT_MAGIC && !ProofIo::supports_compact(&file) {
            GROUP_MAGIC
        } else {
            magic
        };
        file.write_all_at(&identity.encode(magic), 0)?;
        let proof = if magic == COMPACT_MAGIC {
            ProofIo::compact(&path, &file)
        } else {
            ProofIo::Full
        };
        file.sync_all()?;
        io_directory.sync_all()?;
        IoFile::new(File::open(
            directory
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?)
        .sync_all()?;
        store.transaction(|tx| {
            if tx.get(&key)?.is_some() {
                return Err(Error::Conflict(
                    "Pool already has this shard binding".into(),
                ));
            }
            identity.put_cursor(tx, Cursor::EMPTY)
        })?;
        Self::new(store, file, proof, identity, 0, 0, grouped)
    }

    pub fn open(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        Self::open_with_pending(directory, store, shard, |_, _, _| {})
    }

    /// Observe borrowed pending approvals after verifying their bodies during the raw scan.
    pub(super) fn open_with_pending(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        observe: impl FnMut(&Store, u64, &Record),
    ) -> Result<Self> {
        let _memory = store.reserve_memory(BUFFER_CHARGE)?;
        let io_directory = IoFile::new(File::open(directory)?);
        store.attach_journal_io_file(&io_directory)?;
        let path = directory.join("pipeline");
        let file = open_file(&path, false, &io_directory)?;
        lock(&file)?;
        let header = page_at(&file, 0)?;
        let magic = match &header[..8] {
            magic if magic == COMPACT_MAGIC => COMPACT_MAGIC,
            magic if magic == GROUP_MAGIC => GROUP_MAGIC,
            _ => MAGIC,
        };
        let grouped = magic != MAGIC;
        let identity = Identity::decode(&header, magic)?;
        if identity.pool != store.id()
            || identity.shard != shard
            || !((identity.capacity - HEADER).is_multiple_of(Self::record_bytes(grouped)))
            || file.metadata()?.len() != identity.capacity
        {
            return Err(corrupt("pipeline journal geometry or Pool mismatch"));
        }
        let (cut, reuse_cut) = {
            // The cursor and reuse grant are certified by the same committed root.
            let snapshot = store.snapshot()?;
            let cut = Self::read_checkpoint(
                identity,
                |key| snapshot.get(key),
                "Pool has no durable binding for this pipeline",
            )?;
            let reuse_cut = match snapshot.get(&Self::reuse_key(identity))? {
                None => 0,
                Some(raw) if raw.len() == 24 && raw[..16] == identity.incarnation => {
                    u64::from_be_bytes(raw[16..].try_into().unwrap())
                }
                Some(_) => return Err(corrupt("pipeline reuse marker belongs to another journal")),
            };
            (cut, reuse_cut)
        };
        let proof = if magic == COMPACT_MAGIC {
            if !ProofIo::supports_compact(&file) {
                return Err(Error::InvalidArgument(
                    "compact pipeline requires 4 KiB filesystem blocks",
                ));
            }
            ProofIo::compact(&path, &file)
        } else {
            ProofIo::Full
        };
        let mut journal = Self::new(
            store,
            file,
            proof,
            identity,
            cut.sequence,
            reuse_cut,
            grouped,
        )?;
        if journal.read.cursor(cut.sequence)? != cut
            || !(reuse_cut..=journal.cycle_end()).contains(&cut.sequence)
        {
            return Err(corrupt(
                "pipeline checkpoint cursor disagrees with its sequence",
            ));
        }
        journal.recover(observe)?;
        Ok(journal)
    }

    fn new(
        store: Arc<Store>,
        file: IoFile,
        proof: ProofIo,
        identity: Identity,
        checkpointed: u64,
        reuse_cut: u64,
        grouped: bool,
    ) -> Result<Self> {
        let checkpoints = Arc::new(PipelineCheckpoints {
            _lease: store.reserve_memory(
                size_of::<PipelineCheckpoints>()
                    + size_of::<PipelineFiles>()
                    + 4 * size_of::<usize>(),
            )?,
            store: store.clone(),
            identity,
            grouped,
            turn: Mutex::new(()),
            sequence: AtomicU64::new(checkpointed),
            fenced: AtomicBool::new(false),
        });
        Ok(Self {
            store,
            read: PipelineRead {
                files: Arc::new(PipelineFiles { file, proof }),
                identity,
                owner: next_owner()?,
                grouped,
            },
            committed: checkpointed,
            checkpoints,
            reuse_cut,
            pending: None,
        })
    }

    pub(super) const fn max_payload_pages(grouped: bool) -> usize {
        if grouped { 2 } else { 1 }
    }

    pub(super) fn payload_pages_per_approval(&self) -> usize {
        Self::max_payload_pages(self.read.grouped)
    }

    fn record_bytes(grouped: bool) -> u64 {
        (Self::max_payload_pages(grouped) as u64 + 2) * HEADER
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn grouped(&self) -> bool {
        self.read.grouped
    }

    fn capacity(&self) -> u64 {
        (self.read.identity.capacity - HEADER) / Self::record_bytes(self.read.grouped)
    }

    fn logical_identity(identity: Identity) -> Identity {
        Identity {
            capacity: i64::MAX as u64,
            ..identity
        }
    }

    fn read_checkpoint(
        identity: Identity,
        read: impl FnOnce(&[u8]) -> Result<Option<crate::Value>>,
        missing: &'static str,
    ) -> Result<Cursor> {
        let saved = read(&identity.checkpoint_key())?.ok_or_else(|| corrupt(missing))?;
        Self::logical_identity(identity).read_cursor(Some(&saved))
    }

    fn cycle_end(&self) -> u64 {
        self.reuse_cut.saturating_add(self.capacity())
    }

    fn reuse_key(identity: Identity) -> [u8; 21] {
        let mut key = *b"\x80volume/pipe-reuse/\x00\x00";
        key[19..].copy_from_slice(&identity.shard.to_be_bytes());
        key
    }

    /// The typed index has durably materialized all references through `cut`.
    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn authorize_reuse_through(&mut self, cut: u64) -> Result<()> {
        self.authorize_reuse_with(cut, |store, key, marker, check| {
            store.transaction_wait(Duration::from_secs(2), |tx| {
                check.validate(|key| tx.get(key))?;
                tx.put(key, marker)
            })
        })
    }

    /// The caller checks the durable cursor and commits the marker with any remaining references.
    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn authorize_reuse_with(
        &mut self,
        cut: u64,
        commit: impl FnOnce(&Store, &[u8], &[u8], &ReuseCheck) -> Result<()>,
    ) -> Result<()> {
        self.healthy()?;
        if self.pending.is_some()
            || self.committed != self.cycle_end()
            || !(self.reuse_cut < cut && cut <= self.checkpointed_sequence())
        {
            return Err(Error::Conflict(
                "pipeline reuse requires a new prefix of the durable cut".into(),
            ));
        }
        let check = ReuseCheck {
            identity: self.read.identity,
            checkpoint: self.read.cursor(self.checkpointed_sequence())?,
        };
        let mut marker = [0; 24];
        marker[..16].copy_from_slice(&self.read.identity.incarnation);
        marker[16..].copy_from_slice(&cut.to_be_bytes());
        commit(
            &self.store,
            &Self::reuse_key(self.read.identity),
            &marker,
            &check,
        )?;
        self.reuse_cut = cut;
        Ok(())
    }

    pub(super) fn healthy(&self) -> Result<()> {
        self.checkpoints.healthy()
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn store(&self) -> &Arc<Store> {
        &self.store
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn can_stage(&self, count: u64) -> Result<bool> {
        self.healthy()?;
        let next = self.read.cursor(self.committed.saturating_add(count))?;
        Ok(next.sequence <= self.cycle_end()
            && (self.read.grouped || count != 2 || !self.wraps_before(next.sequence)))
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn reuse_count(&self) -> u64 {
        self.reuse_cut.div_ceil(self.capacity())
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn reuse_cut(&self) -> u64 {
        self.reuse_cut
    }

    pub(super) fn checkpointed_sequence(&self) -> u64 {
        self.checkpoints.sequence()
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn checkpoints(&self) -> Arc<PipelineCheckpoints> {
        self.checkpoints.clone()
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn checkpoint_frontiers(&self) -> Result<(Cursor, Cursor)> {
        Ok((
            self.read.cursor(self.checkpointed_sequence())?,
            self.read.cursor(self.committed)?,
        ))
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn incarnation(&self) -> [u8; 16] {
        self.read.identity.incarnation
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn fence(&mut self) {
        self.checkpoints.fenced.store(true, Ordering::Release);
        self.cancel();
    }

    fn check_stage(&self, sequence: u64, mutation: &[u8]) -> Result<Cursor> {
        self.healthy()?;
        if sequence - self.checkpointed_sequence() > SLOTS {
            return Err(Error::ResourceExhausted(
                "pipeline journal needs a checkpoint".into(),
            ));
        }
        if sequence > self.cycle_end() {
            return Err(Error::ResourceExhausted("pipeline file is full".into()));
        }
        if mutation.is_empty() || mutation.len() > self.read.files.proof.mutation_limit() {
            return Err(Error::InvalidArgument(
                "publication mutation outside page bound",
            ));
        }
        self.read.cursor(sequence)
    }

    fn prepare(&self, cut: Cursor, pages: &[&Page], mutation: &[u8]) -> Result<Pending> {
        let working = self.store.reserve_memory(BUFFER_CHARGE)?;
        let reply_memory = self
            .store
            .reserve_memory(size_of::<PublishedRecord>() + mutation.len())?;
        let mut hash = blake3::Hasher::new();
        for page in pages {
            hash.update(page.as_slice());
        }
        Ok(Pending {
            record: Record {
                owner: self.read.owner,
                incarnation: self.read.identity.incarnation,
                offset: cut.tails[0] - Self::record_bytes(self.read.grouped),
                bytes: pages.len() as u64 * HEADER,
                payload_hash: *hash.finalize().as_bytes(),
                framed: false,
                mutation: mutation.to_vec(),
                cut,
            },
            reply_memory,
            _working: working,
        })
    }

    /// Stabilize the first body. No publication exists until advance or finish succeeds.
    pub fn stage(&mut self, data: &Page, mutation: &[u8]) -> Result<()> {
        self.stage_parts(&[data], mutation)
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn publish_group(
        &mut self,
        pages: [&Page; 2],
        mutation: &[u8],
    ) -> Result<PublishedRecord> {
        if !self.read.grouped {
            return Err(Error::InvalidArgument(
                "pipeline layout has no grouped slot",
            ));
        }
        self.stage_parts(&pages, mutation)?;
        self.finish()
    }

    fn stage_parts(&mut self, pages: &[&Page], mutation: &[u8]) -> Result<()> {
        if self.pending.is_some() {
            return Err(Error::Conflict("pipeline already has a staged body".into()));
        }
        let cut = self.check_stage(self.committed + 1, mutation)?;
        let body = self.prepare(cut, pages, mutation)?;
        let permit = self.store.admit(Kind::Journal)?;
        self.healthy()?;
        let result = self
            .read
            .files
            .file
            .observe_journal_phase(JournalPhase::Payload, || {
                frames::write_durable(
                    &self.read.files.file,
                    self.read.physical_offset(body.record.offset),
                    pages.iter().map(|page| page.as_slice()),
                )
            });
        if let Err(error) = result {
            self.checkpoints.fenced.store(true, Ordering::Release);
            return Err(error.into());
        }
        self.pending = Some(Staged { body, permit });
        Ok(())
    }

    /// Approve the stable body and make the next body stable in the same range write.
    pub fn advance(&mut self, data: &Page, mutation: &[u8]) -> Result<PublishedRecord> {
        if self.read.grouped {
            return Err(Error::InvalidArgument(
                "grouped pipeline does not stage a following body",
            ));
        }
        if self.pending.is_none() {
            return Err(Error::InvalidArgument("pipeline has no staged body"));
        }
        let cut = self.check_stage(self.committed + 2, mutation)?;
        if self.wraps_before(cut.sequence) {
            return Err(Error::ResourceExhausted(
                "pipeline advance crosses the physical ring boundary".into(),
            ));
        }
        let next = self.prepare(cut, &[data], mutation)?;
        self.publish(Some((next, data)))
    }

    fn wraps_before(&self, sequence: u64) -> bool {
        (sequence - 1).is_multiple_of(self.capacity())
    }

    /// Approve the stable body without waiting for another request.
    pub fn finish(&mut self) -> Result<PublishedRecord> {
        self.publish(None)
    }

    /// Cancel an unapproved body. Its slot may be overwritten on the next stage.
    pub fn cancel(&mut self) {
        self.pending = None;
    }

    fn publish(&mut self, next: Option<(Pending, &Page)>) -> Result<PublishedRecord> {
        self.healthy()?;
        let Staged {
            body:
                Pending {
                    record,
                    reply_memory,
                    _working,
                },
            permit,
        } = self
            .pending
            .take()
            .ok_or(Error::InvalidArgument("pipeline has no staged body"))?;
        #[cfg(feature = "journal-pipeline-experiment")]
        if model::io::trace::enabled()
            && self.read.grouped
            && record.bytes == HEADER
            && let Some(trace) = model::io::trace::current()
        {
            let next_sequence = record.sequence().checked_add(1);
            trace.mark_block_singleton_proof(
                next_sequence.is_some_and(|next| next - self.checkpointed_sequence() <= SLOTS),
                next_sequence.is_some_and(|next| next <= self.cycle_end()),
                3 * PAGE_BYTES <= self.read.files.file.max_transfer(),
            );
        }
        let result = self.read.files.proof.publish(
            &self.read.files.file,
            self.read.physical_offset(record.offset) + self.read.proof_offset(),
            &record,
            next.as_ref().map(|(_, body)| *body),
            record.sequence() > self.capacity(),
        );
        if let Err(error) = result {
            self.checkpoints.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(format!(
                "pipeline approval may have reached storage: {error}"
            )));
        }
        self.committed = record.sequence();
        // A combined write advances the same serialized append lane.
        self.pending = next.map(|(body, _)| Staged { body, permit });
        Ok(PublishedRecord {
            record,
            _memory: reply_memory,
        })
    }

    pub fn pending_approvals(&self) -> u64 {
        self.committed - self.checkpointed_sequence()
    }

    pub fn read_payload(&self, extent: Extent, output: &mut Page) -> Result<()> {
        self.healthy()?;
        let _view = self.store.admit(Kind::View)?;
        self.payload_sequence(extent)?;
        self.read.read_payload(extent, output)
    }

    pub(super) fn payload_sequence(&self, extent: Extent) -> Result<u64> {
        self.read
            .check_payload_sequence(extent, self.reuse_cut, self.committed)
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn payload_layout(&self) -> PayloadLayout {
        self.read.payload_layout()
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn reuse_reader(&self, end: u64) -> PipelineReuseReader {
        PipelineReuseReader {
            read: self.read.clone(),
            checkpoints: self.checkpoints.clone(),
            floor: self.reuse_cut,
            end,
        }
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn reuse_scan_due(&self) -> bool {
        self.cycle_end().saturating_sub(self.committed) <= SLOTS * 2
            && self.checkpointed_sequence() > self.reuse_cut
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn checkpoint_in(&self, snapshot: &crate::Snapshot) -> Result<u64> {
        Self::read_checkpoint(
            self.read.identity,
            |key| snapshot.get(key),
            "pipeline checkpoint binding disappeared",
        )
        .map(|cursor| cursor.sequence)
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn retained_record(&self, sequence: u64) -> Result<Record> {
        self.healthy()?;
        self.read.retained_record(
            &self.store,
            self.reuse_cut,
            self.checkpointed_sequence(),
            sequence,
        )
    }

    fn read_record(&self, sequence: u64) -> Result<Option<Record>> {
        self.read
            .read_record_after(sequence, self.checkpointed_sequence())
    }

    fn recover(&mut self, mut observe: impl FnMut(&Store, u64, &Record)) -> Result<()> {
        let mut missing = false;
        let last = self
            .checkpointed_sequence()
            .saturating_add(SLOTS + 1)
            .min(self.cycle_end());
        for sequence in self.checkpointed_sequence() + 1..=last {
            let Some(record) = self.read_record(sequence)? else {
                missing = true;
                continue;
            };
            if missing || sequence - self.checkpointed_sequence() > SLOTS {
                return Err(corrupt("pipeline approvals do not form a bounded prefix"));
            }
            let physical = self.read.physical_offset(record.offset);
            let mut hash = blake3::Hasher::new();
            for offset in (0..record.bytes).step_by(PAGE_BYTES) {
                hash.update(&page_at(&self.read.files.file, physical + offset)?);
            }
            if *hash.finalize().as_bytes() != record.payload_hash {
                return Err(corrupt("approved pipeline body digest differs"));
            }
            self.committed = sequence;
            observe(&self.store, self.checkpointed_sequence(), &record);
        }
        Ok(())
    }

    /// Visit the approved prefix after the Store's durable cut.
    pub fn visit_pending(&self, mut visit: impl FnMut(&Record) -> Result<()>) -> Result<()> {
        self.healthy()?;
        let _view = self.store.admit(Kind::View)?;
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        for sequence in self.checkpointed_sequence() + 1..=self.committed {
            let record = self
                .read_record(sequence)?
                .ok_or_else(|| corrupt("approved pipeline record disappeared"))?;
            visit(&record)?;
        }
        Ok(())
    }

    /// Checkpoint approved records as references, leaving any staged body unpublished.
    pub fn checkpoint(
        &mut self,
        maximum: usize,
        materialize: impl FnMut(&mut Transaction<'_>, &Record) -> Result<()>,
    ) -> Result<usize> {
        let checkpoints = self.checkpoints.clone();
        let _turn = checkpoints.lock()?;
        self.checkpoint_records(maximum, materialize)
    }

    pub(super) fn checkpoint_records(
        &mut self,
        maximum: usize,
        mut materialize: impl FnMut(&mut Transaction<'_>, &Record) -> Result<()>,
    ) -> Result<usize> {
        self.checkpoint_with(maximum, false, |journal, tx, end| {
            for sequence in journal.checkpointed_sequence() + 1..=end {
                let record = journal
                    .read_record(sequence)?
                    .ok_or_else(|| corrupt("approved pipeline record disappeared"))?;
                materialize(tx, &record)?;
            }
            Ok(())
        })
        .map(|count| count.unwrap_or(0))
    }

    pub(super) fn checkpoint_with(
        &mut self,
        maximum: usize,
        allow_budget_decline: bool,
        materialize: impl FnOnce(&Self, &mut Transaction<'_>, u64) -> Result<()>,
    ) -> Result<Option<usize>> {
        self.healthy()?;
        if maximum == 0 || maximum as u64 > SLOTS {
            return Err(Error::InvalidArgument("invalid pipeline checkpoint batch"));
        }
        let end = self
            .committed
            .min(self.checkpointed_sequence() + maximum as u64);
        if end == self.checkpointed_sequence() {
            return Ok(Some(0));
        }
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let start = self.read.cursor(self.checkpointed_sequence())?;
        let cut = self.read.cursor(end)?;
        let mut probe = CheckpointWriterProbe::start(&self.checkpoints, start, cut, false);
        let mut tx = self.store.begin_write_wait(Duration::from_secs(2))?;
        if let Some(probe) = &mut probe {
            probe.writer_ns = model::io::trace::monotonic_ns();
        }
        let stage = JournalPhase::BlockCheckpoint.observe_store(|| {
            self.checkpoints.validate(start, |key| tx.get(key))?;
            materialize(self, &mut tx, end)?;
            self.read.identity.put_cursor(&mut tx, cut)
        });
        if let Err(error) = stage {
            if allow_budget_decline && matches!(error, Error::ResourceExhausted(_)) {
                tx.abort()?;
                if !self.store.is_fenced() {
                    return Ok(None);
                }
            }
            return Err(error);
        }
        if let Some(probe) = &mut probe {
            probe.commit_ns = model::io::trace::monotonic_ns();
        }
        let commit = JournalPhase::BlockCheckpoint.observe_store(|| tx.commit());
        let result = self.checkpoints.finish(cut, commit);
        if self.checkpoints.healthy().is_err() {
            self.cancel();
        }
        if let Some(probe) = &mut probe {
            probe.ok = result.is_ok();
        }
        match result {
            Err(Error::ResourceExhausted(_)) if allow_budget_decline && !self.store.is_fenced() => {
                Ok(None)
            }
            result => result.map(|()| Some((cut.sequence - start.sequence) as usize)),
        }
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(super) fn checkpoint_sorted<'a>(
        &mut self,
        references: impl ExactSizeIterator<Item = crate::tree::Mutation<'a>>,
    ) -> Result<usize> {
        self.healthy()?;
        if self.pending_approvals() == 0 {
            return Ok(0);
        }
        let (start, cut) = self.checkpoint_frontiers()?;
        let result = self
            .checkpoints
            .commit_sorted(start, cut, references, false);
        if self.checkpoints.healthy().is_err() {
            self.cancel();
        }
        result
    }
}

#[cfg(test)]
mod tests;
