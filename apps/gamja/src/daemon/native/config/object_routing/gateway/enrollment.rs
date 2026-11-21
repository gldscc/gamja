//! Durable assignment of an unused, whole-bucket remote S3 owner.
use super::super::super::super::ObjectBucketEnrollment;
use super::*;

pub(crate) const PREFIX: &str = "s3-enrolled/";
pub(crate) const DETACHED: &[u8] = b"v1";

pub(crate) fn enrollment_key(dataset: u64) -> String {
    format!("{PREFIX}{dataset}")
}

pub(crate) fn detached_key(dataset: u64) -> String {
    format!("s3-enrollment-detached/{dataset}")
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Enrollment {
    pub bucket: String,
    dataset: u64,
    shard: u32,
    endpoint: Endpoint,
    pool: [u8; 16],
}

pub(crate) fn proof(pool: [u8; 16], dataset: u64, epoch: u64) -> [u8; 32] {
    let mut body = [0; 64];
    body[..32].copy_from_slice(b"gamja s3 whole-owner enrollment\0");
    body[32..48].copy_from_slice(&pool);
    body[48..56].copy_from_slice(&dataset.to_be_bytes());
    body[56..64].copy_from_slice(&epoch.to_be_bytes());
    ChunkId::from_bytes(&body).0
}

impl Enrollment {
    pub(crate) fn prepare(
        current: &Settings,
        native: &Native,
        limits: PeerLimits,
        input: ObjectBucketEnrollment,
    ) -> Result<(Self, Settings, Option<Arc<RangeObjects>>)> {
        let proposed = native
            .object_routing
            .as_ref()
            .ok_or(Error::InvalidArgument(
                "candidate object routing is not configured",
            ))?;
        let (scope, endpoint) = selected(proposed, input.dataset, input.shard)?;
        if !scope.start.is_empty()
            || scope.end.is_some()
            || endpoint.address != input.address
            || endpoint.epoch != input.epoch
            || input.pool == [0; 16]
            || native
                .s3
                .as_ref()
                .and_then(|s3| s3.buckets.get(&input.bucket))
                != Some(&input.dataset)
        {
            return Err(conflict(
                "object enrollment requires the approved whole-bucket route",
            ));
        }
        let enrollment = Self {
            bucket: input.bucket,
            dataset: input.dataset,
            shard: input.shard,
            endpoint,
            pool: input.pool,
        };
        let mut next = current.clone();
        if !enrollment.install(&mut next)? {
            return Ok((enrollment, next, None));
        }
        let (dataset, index) = find(proposed, enrollment.dataset, enrollment.shard)?;
        let route = &proposed.datasets[dataset];
        let client = route.ranges[index].connect(limits, proposed.epoch)?;
        if client.activation_digest()?
            != Some(proof(
                enrollment.pool,
                enrollment.dataset,
                enrollment.endpoint.epoch,
            ))
        {
            return Err(conflict(
                "remote object owner does not match the planned Pool or whole-bucket scope",
            ));
        }
        if !client
            .list_objects(DatasetId(enrollment.dataset), "", None, 1)?
            .objects
            .is_empty()
        {
            return Err(conflict("new object owner dataset is not empty"));
        }
        let owners: Arc<OwnerMap<Service>> = Arc::new(OwnerMap::new(
            next.epoch,
            [(ShardId(enrollment.shard), Arc::new(client) as Service)],
        )?);
        let service = Arc::new(RangeObjects::new(
            DatasetId(enrollment.dataset),
            route.layout(),
            owners,
        )?);
        Ok((enrollment, next, Some(service)))
    }

    pub(crate) fn dataset(&self) -> DatasetId {
        DatasetId(self.dataset)
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.endpoint.address
    }

    pub(crate) fn key(&self) -> String {
        enrollment_key(self.dataset)
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|error| Error::Backend(Box::new(error)))?;
        if bytes.len() > MAX_ATOMIC_STATE_BYTES - 4096 {
            return Err(Error::InvalidArgument(
                "object enrollment exceeds the atomic state budget",
            ));
        }
        Ok(bytes)
    }

    fn install(&self, settings: &mut Settings) -> Result<bool> {
        self.endpoint.validate()?;
        if settings.owner.is_some()
            || self.dataset >= MAX_DATASET
            || self.shard >= 65_536
            || self.pool == [0; 16]
        {
            return Err(conflict(
                "object enrollment requires a valid gateway dataset and dedicated Pool",
            ));
        }
        if settings
            .datasets
            .iter()
            .any(|entry| entry.dataset == self.dataset)
        {
            let (scope, endpoint) = selected(settings, self.dataset, self.shard)?;
            return if scope.start.is_empty() && scope.end.is_none() && endpoint == self.endpoint {
                Ok(false)
            } else {
                Err(conflict(
                    "object enrollment conflicts with an existing route",
                ))
            };
        }
        if settings.epoch < self.endpoint.epoch {
            for range in settings
                .datasets
                .iter_mut()
                .flat_map(|dataset| &mut dataset.ranges)
            {
                range.owner_epoch.get_or_insert(settings.epoch);
            }
            settings.epoch = self.endpoint.epoch;
        }
        settings.datasets.push(Dataset {
            dataset: self.dataset,
            ranges: vec![Range {
                start: String::new(),
                reserved: false,
                shard: self.shard,
                owner_epoch: Some(self.endpoint.epoch),
                address: Some(self.endpoint.address),
                token_file: Some(self.endpoint.token_file.clone()),
                tls: self.endpoint.tls.clone(),
            }],
        });
        Ok(true)
    }
}

pub(crate) fn restore(
    settings: &mut Option<Settings>,
    records: &dyn StateStore,
    only_missing: bool,
) -> Result<BTreeSet<u64>> {
    let page = records.list(PREFIX, None, contracts::state::MAX_STATE_BATCH)?;
    let mut detached = BTreeSet::new();
    if page.next_cursor.is_some() {
        return Err(corrupt("object enrollment limit exceeded"));
    }
    for key in page.keys {
        let bytes = records
            .load(&key)?
            .ok_or_else(|| corrupt("object enrollment record is missing"))?;
        let enrollment: Enrollment = serde_json::from_slice(&bytes)
            .map_err(|_| corrupt("invalid object enrollment record"))?;
        if enrollment.key() != key {
            return Err(corrupt("object enrollment key differs from the record"));
        }
        if let Some(marker) = records.load(&detached_key(enrollment.dataset))? {
            if marker.as_ref() != DETACHED {
                return Err(corrupt("invalid object enrollment detachment"));
            }
            detached.insert(enrollment.dataset);
        }
        let settings = settings.get_or_insert_with(empty_gateway);
        if only_missing
            && settings
                .datasets
                .iter()
                .any(|route| route.dataset == enrollment.dataset)
        {
            continue;
        }
        enrollment.install(settings)?;
    }
    Ok(detached)
}

pub(crate) fn prune_detached(settings: Option<&mut Settings>, detached: &BTreeSet<u64>) {
    if let Some(settings) = settings {
        settings
            .datasets
            .retain(|route| !detached.contains(&route.dataset));
    }
}

pub(crate) fn empty_gateway() -> Settings {
    Settings {
        epoch: 1,
        datasets: Vec::new(),
        pools: Vec::new(),
        owner: None,
    }
}
