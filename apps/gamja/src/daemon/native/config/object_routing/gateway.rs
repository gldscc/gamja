//! Durable remote gateway routing overrides, scoped to an existing range.
use super::*;
pub(crate) mod enrollment;
pub(crate) mod reservation;

pub(crate) const RECORD_SCOPE: &str = "object-gateway-routes";
const PREFIX: &str = "range/";
const RETIRED: &[u8] = b"v1";

pub(crate) struct VerifiedActivation {
    pub source_epoch: u64,
    pub epoch: u64,
    pub pool: [u8; 16],
    pub digest: [u8; 32],
}

pub(crate) struct Override {
    scope: Scope,
    current: Endpoint,
    target: Endpoint,
    activation: VerifiedActivation,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Scope {
    dataset: u64,
    shard: u32,
    start: String,
    end: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Endpoint {
    address: SocketAddr,
    epoch: u64,
    token_file: PathBuf,
    tls: Option<Tls>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    scope: Scope,
    previous_address: SocketAddr,
    previous_epoch: u64,
    target: Endpoint,
    pool: [u8; 16],
    activation_digest: [u8; 32],
}

impl Override {
    pub(crate) fn new(
        current: &Settings,
        proposed: &Settings,
        dataset: u64,
        shard: u32,
        activation: VerifiedActivation,
    ) -> Result<Self> {
        let (scope, current) = selected(current, dataset, shard)?;
        let (target_scope, target) = selected(proposed, dataset, shard)?;
        if scope != target_scope
            || activation.source_epoch == 0
            || activation.source_epoch.checked_add(1) != Some(activation.epoch)
            || activation.epoch != target.epoch
            || (current != target && current.epoch != activation.source_epoch)
        {
            return Err(conflict(
                "object gateway activation differs from the current range",
            ));
        }
        Ok(Self {
            scope,
            current,
            target,
            activation,
        })
    }

    pub(crate) fn dataset(&self) -> DatasetId {
        DatasetId(self.scope.dataset)
    }

    /// Persist the exact successor. An identical durable authorization is an idempotent retry.
    /// The caller serializes this with runtime view publication.
    pub(crate) fn apply(&self, records: &dyn StateStore) -> Result<bool> {
        ensure_endpoint_live(records, self.target.address)?;
        let key = self.scope.key();
        let saved = records.load(&key)?;
        let condition = if let Some(bytes) = &saved {
            let record = Record::decode(&key, bytes)?;
            if record.scope != self.scope || record.pool != self.activation.pool {
                return Err(conflict("object gateway range scope or Pool changed"));
            }
            if record.target == self.target
                && record.activation_digest == self.activation.digest
                && record.previous_epoch == self.activation.source_epoch
                && (self.current == self.target || record.previous_address == self.current.address)
            {
                return Ok(false);
            }
            if record.target != self.current {
                return Err(conflict("object gateway route changed before publication"));
            }
            StateCondition::Revision(ChunkId::from_bytes(bytes))
        } else {
            StateCondition::Missing
        };
        if self.current.epoch != self.activation.source_epoch {
            return Err(conflict(
                "object gateway successor has no matching durable authorization",
            ));
        }
        let record = Record {
            version: 1,
            scope: self.scope.clone(),
            previous_address: self.current.address,
            previous_epoch: self.current.epoch,
            target: self.target.clone(),
            pool: self.activation.pool,
            activation_digest: self.activation.digest,
        };
        let bytes = serde_json::to_vec(&record).map_err(|e| Error::Backend(Box::new(e)))?;
        let publication = placement::PublishedOwner::new(
            self.activation.pool,
            self.activation.source_epoch,
            self.activation.pool,
        )?;
        placement::publish_owner(
            records,
            key,
            condition,
            StateCondition::Any,
            bytes,
            publication,
        )?;
        Ok(true)
    }

    /// Prepare a runtime view without allowing the candidate to change unrelated ranges.
    pub(crate) fn install(&self, settings: &mut Settings) -> Result<()> {
        let (scope, endpoint) = selected(settings, self.scope.dataset, self.scope.shard)?;
        if scope != self.scope || (endpoint != self.current && endpoint != self.target) {
            return Err(conflict("object gateway route changed before installation"));
        }
        install(settings, &self.scope, &self.target)
    }
}

fn retired_key(address: SocketAddr) -> String {
    format!("retired-endpoint/{address}")
}

pub(crate) fn ensure_endpoint_live(records: &dyn StateStore, address: SocketAddr) -> Result<()> {
    if records.load(&retired_key(address))?.is_some() {
        return Err(conflict("object endpoint has been retired"));
    }
    Ok(())
}

pub(crate) fn check_endpoints(settings: Option<&Settings>, records: &dyn StateStore) -> Result<()> {
    let Some(settings) = settings else {
        return Ok(());
    };
    let mut seen = BTreeSet::new();
    for address in settings
        .datasets
        .iter()
        .flat_map(|dataset| &dataset.ranges)
        .filter_map(|range| range.address)
    {
        if seen.insert(address) {
            ensure_endpoint_live(records, address)?;
        }
    }
    Ok(())
}

/// The sole gateway publisher serializes this with new route publication.
pub(crate) fn retire_endpoint(
    settings: &Settings,
    records: &dyn StateStore,
    address: SocketAddr,
    detached: &BTreeSet<u64>,
) -> Result<()> {
    if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
        return Err(Error::InvalidArgument("invalid object endpoint"));
    }
    let mut effective = settings.clone();
    merge_transfers(Some(&mut effective), records)?;
    enrollment::prune_detached(Some(&mut effective), detached);
    if effective
        .datasets
        .iter()
        .flat_map(|dataset| &dataset.ranges)
        .any(|range| range.address == Some(address))
    {
        return Err(conflict("object endpoint still owns a gateway range"));
    }
    let key = retired_key(address);
    match records.load(&key)? {
        Some(value) if value.as_ref() == RETIRED => Ok(()),
        Some(_) => Err(corrupt("invalid object endpoint retirement record")),
        None => records.apply(&[StateMutation {
            key,
            condition: StateCondition::Missing,
            value: Some(RETIRED.to_vec()),
        }]),
    }
}

/// The persisted endpoint wins whenever static settings are at an older owner epoch.
pub(crate) fn merge(settings: Option<&mut Settings>, records: &dyn StateStore) -> Result<()> {
    let mut settings = settings;
    reservation::restore(settings.as_deref_mut(), records)?;
    merge_transfers(settings, records)
}

fn merge_transfers(settings: Option<&mut Settings>, records: &dyn StateStore) -> Result<()> {
    let mut page = records.list(PREFIX, None, contracts::state::MAX_STATE_BATCH)?;
    if page.keys.is_empty() {
        return Ok(());
    }
    let settings = settings
        .ok_or_else(|| conflict("persisted object gateway routes require object routing"))?;
    let mut effective = settings.clone();
    loop {
        for key in page.keys {
            let bytes = records
                .load(&key)?
                .ok_or_else(|| corrupt("object gateway route is missing"))?;
            let record = Record::decode(&key, &bytes)?;
            record.verify_publication(records, &key, &bytes)?;
            install(&mut effective, &record.scope, &record.target)?;
        }
        let Some(cursor) = page.next_cursor else {
            break;
        };
        page = records.list(PREFIX, Some(&cursor), contracts::state::MAX_STATE_BATCH)?;
    }
    *settings = effective;
    Ok(())
}

impl Scope {
    fn key(&self) -> String {
        format!("{PREFIX}{}/{}", self.dataset, self.shard)
    }
}

impl Endpoint {
    fn from_range(range: &Range, map_epoch: u64) -> Result<Self> {
        let endpoint = Self {
            address: range
                .address
                .ok_or_else(|| conflict("object gateway range must remain remote"))?,
            epoch: range.epoch(map_epoch),
            token_file: range
                .token_file
                .clone()
                .ok_or_else(|| conflict("object gateway range needs a token file"))?,
            tls: range.tls.clone(),
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    fn validate(&self) -> Result<()> {
        let ip = self.address.ip();
        if self.epoch == 0
            || self.address.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || (!ip.is_loopback() && self.tls.is_none())
            || !valid_path(&self.token_file)
            || !self.token_file.is_absolute()
            || self.tls.as_ref().is_some_and(|tls| {
                !tls.valid_paths()
                    || ![&tls.ca_file, &tls.certificate_file, &tls.key_file]
                        .into_iter()
                        .all(|path| path.is_absolute())
            })
        {
            return Err(Error::InvalidArgument(
                "invalid object gateway peer or unresolved credentials",
            ));
        }
        Ok(())
    }
}

impl Record {
    fn verify_publication(&self, records: &dyn StateStore, key: &str, bytes: &[u8]) -> Result<()> {
        if let Some(witness) =
            placement::read_publication(&|key| records.load(key), key, Some(bytes))?
            && (witness.source != self.pool
                || witness.destination != self.pool
                || witness.epoch != self.target.epoch)
        {
            return Err(corrupt("object route differs from the owner publication"));
        }
        Ok(())
    }

    fn decode(key: &str, bytes: &[u8]) -> Result<Self> {
        let invalid = || corrupt("invalid durable object gateway route");
        if bytes.len() > MAX_ATOMIC_STATE_BYTES {
            return Err(invalid());
        }
        let record: Self = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if record.version != 1
            || record.scope.key() != key
            || record.previous_epoch == 0
            || record.previous_epoch.checked_add(1) != Some(record.target.epoch)
            || record.previous_address.port() == 0
        {
            return Err(invalid());
        }
        RangeObjects::validate_scope(&record.scope.start, record.scope.end.as_deref())
            .map_err(|_| invalid())?;
        record.target.validate().map_err(|_| invalid())?;
        Ok(record)
    }
}

fn selected(settings: &Settings, dataset: u64, shard: u32) -> Result<(Scope, Endpoint)> {
    let (route, index) = find(settings, dataset, shard)?;
    let ranges = &settings.datasets[route].ranges;
    let range = &ranges[index];
    let scope = Scope {
        dataset,
        shard,
        start: range.start.clone(),
        end: ranges.get(index + 1).map(|next| next.start.clone()),
    };
    Ok((scope, Endpoint::from_range(range, settings.epoch)?))
}

pub(crate) fn remote_address(settings: &Settings, dataset: u64, shard: u32) -> Result<SocketAddr> {
    Ok(selected(settings, dataset, shard)?.1.address)
}

fn find(settings: &Settings, dataset: u64, shard: u32) -> Result<(usize, usize)> {
    if settings.owner.is_some() {
        return Err(conflict(
            "object gateway overrides require a separate peer owner",
        ));
    }
    let route = settings
        .datasets
        .iter()
        .position(|row| row.dataset == dataset)
        .ok_or_else(|| conflict("durable object gateway dataset is no longer configured"))?;
    let range = settings.datasets[route]
        .ranges
        .iter()
        .position(|range| range.shard == shard)
        .ok_or_else(|| conflict("durable object gateway range is no longer configured"))?;
    Ok((route, range))
}

fn install(settings: &mut Settings, scope: &Scope, target: &Endpoint) -> Result<()> {
    let (actual, current) = selected(settings, scope.dataset, scope.shard)?;
    if actual != *scope
        || current.epoch > target.epoch
        || (current.epoch == target.epoch && current != *target)
    {
        return Err(conflict(
            "configured range conflicts with the durable object gateway route",
        ));
    }
    if settings.epoch < target.epoch {
        pin_epochs(settings, target.epoch);
    }
    let (route, index) = find(settings, scope.dataset, scope.shard)?;
    set_endpoint(&mut settings.datasets[route].ranges[index], target);
    Ok(())
}

fn pin_epochs(settings: &mut Settings, epoch: u64) {
    for range in settings
        .datasets
        .iter_mut()
        .flat_map(|dataset| &mut dataset.ranges)
    {
        range.owner_epoch.get_or_insert(settings.epoch);
    }
    settings.epoch = epoch;
}

fn set_endpoint(range: &mut Range, target: &Endpoint) {
    range.address = Some(target.address);
    range.owner_epoch = Some(target.epoch);
    range.token_file = Some(target.token_file.clone());
    range.tls.clone_from(&target.tls);
}

fn conflict(message: &str) -> Error {
    Error::Conflict(message.into())
}

fn corrupt(message: &str) -> Error {
    Error::Corruption(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use volume::{
        Limits,
        device::{FaultAction, FaultInjection},
    };

    fn settings(epoch: u64, port: u16) -> Settings {
        serde_json::from_value(serde_json::json!({
            "epoch": epoch,
            "datasets": [{"dataset": 7, "ranges": [
                {"start": "", "shard": 0},
                {"start": "m", "shard": 1, "address": format!("127.0.0.1:{port}"), "token_file": "/secrets/token"}
            ]}]
        })).unwrap()
    }

    fn candidate(
        current: &Settings,
        proposed: &Settings,
        source_epoch: u64,
        digest: u8,
    ) -> Result<Override> {
        Override::new(
            current,
            proposed,
            7,
            1,
            VerifiedActivation {
                source_epoch,
                epoch: source_epoch + 1,
                pool: [7; 16],
                digest: [digest; 32],
            },
        )
    }

    #[test]
    fn successive_overrides_survive_stale_and_successor_config_without_changing_local_epochs()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("gateway.img");
        let limits = Limits::default();
        let mut current = settings(4, 9004);
        let pool = pool::Pool::create_image(&path, 16 << 20, limits.clone())?;
        let records = pool.protocol_records(RECORD_SCOPE)?;

        let next = settings(5, 9005);
        let first = candidate(&current, &next, 4, 1)?;
        assert_eq!(first.dataset(), DatasetId(7));
        assert!(first.apply(records.as_ref())?);
        first.install(&mut current)?;
        assert_eq!(current.datasets[0].ranges[0].epoch(current.epoch), 4);
        assert!(!candidate(&current, &next, 4, 1)?.apply(records.as_ref())?);
        assert!(
            candidate(&current, &next, 4, 99)?
                .apply(records.as_ref())
                .is_err()
        );
        let alternate = candidate(&settings(4, 9004), &settings(5, 9105), 4, 3)?;
        assert!(alternate.apply(records.as_ref()).is_err());

        let second = candidate(&current, &settings(6, 9006), 5, 2)?;
        assert!(second.apply(records.as_ref())?);
        second.install(&mut current)?;
        assert_eq!(current.datasets[0].ranges[0].epoch(current.epoch), 4);
        assert!(first.apply(records.as_ref()).is_err());
        drop((records, pool));

        let pool = pool::Pool::open(&[path], limits)?;
        let records = pool.protocol_records(RECORD_SCOPE)?;
        for epoch in 4..=6 {
            let mut boot = settings(epoch, 9000 + epoch as u16);
            merge(Some(&mut boot), records.as_ref())?;
            assert_eq!(boot.datasets[0].ranges[0].epoch(boot.epoch), epoch);
            assert_eq!(selected(&boot, 7, 1)?.1.address.port(), 9006);
            assert_eq!(selected(&boot, 7, 1)?.1.epoch, 6);
        }
        for mut bad in [settings(6, 9106), settings(7, 9007)] {
            assert!(merge(Some(&mut bad), records.as_ref()).is_err());
        }
        let mut no_range = settings(4, 9004);
        no_range.datasets[0].ranges[1].start = "z".into();
        assert!(merge(Some(&mut no_range), records.as_ref()).is_err());
        assert!(merge(None, records.as_ref()).is_err());
        Ok(())
    }

    #[test]
    fn durable_route_cas_reopens_at_the_selected_witness() -> Result<()> {
        fn inject(store: &volume::Store, event: usize) -> Result<()> {
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(FaultInjection {
                event,
                action: FaultAction::FailBefore,
            }))?;
            tx.abort()
        }

        let directory = tempfile::tempdir()?;
        let approval = directory.path().join("approval");
        fs::create_dir(&approval)?;
        let seed = directory.path().join("seed.img");
        let path = directory.path().join("gateway.img");
        let paths = std::slice::from_ref(&path);
        let limits = Limits::default();
        drop(pool::Pool::create_image_with_approval(
            &seed,
            16 << 20,
            Some(&approval),
            limits.clone(),
        )?);
        fs::copy(&seed, &path)?;
        let first = candidate(&settings(4, 9004), &settings(5, 9005), 4, 1)?;
        let calibration = pool::Pool::open_with_approval(paths, Some(&approval), limits.clone())?;
        let store = calibration.raw_store();
        inject(&store, usize::MAX)?;
        let count = || {
            let io = store.telemetry().commit.io;
            (io.write_calls + io.flush_calls) as usize
        };
        let before = count();
        assert!(first.apply(calibration.protocol_records(RECORD_SCOPE)?.as_ref())?);
        let events = count() - before;
        assert!(events > 4);
        drop((store, calibration));

        for (event, committed) in [(1, false), (events - 1, true)] {
            fs::copy(&seed, &path)?;
            let pool = pool::Pool::open_with_approval(paths, Some(&approval), limits.clone())?;
            let store = pool.raw_store();
            inject(&store, event)?;
            let error = first
                .apply(pool.protocol_records(RECORD_SCOPE)?.as_ref())
                .unwrap_err();
            if committed {
                assert!(matches!(error, Error::OutcomeUnknown(_)));
            }
            assert!(store.is_fenced());
            drop((store, pool));

            let pool = pool::Pool::open_with_approval(paths, Some(&approval), limits.clone())?;
            let records = pool.protocol_records(RECORD_SCOPE)?;
            let mut boot = settings(4, 9004);
            merge(Some(&mut boot), records.as_ref())?;
            assert_eq!(
                selected(&boot, 7, 1)?.1.address.port(),
                if committed { 9005 } else { 9004 }
            );
            if committed {
                assert!(!first.apply(records.as_ref())?);
            }
        }
        Ok(())
    }
}
