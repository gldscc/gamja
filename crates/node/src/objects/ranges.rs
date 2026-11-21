use contracts::{
    MAX_OBJECT_BATCH, ObjectPublication, ObjectService,
    frames::VerifiedFrameSource,
    puts::PutPreparation,
    routing::{OwnerMap, ShardId},
    shard::{self, ReadReply, ReadRequest},
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    sync::Arc,
};

const MAX_KEY_BYTES: usize = 4096;

/// Inclusive start of one owner range. The next start is its exclusive end.
#[derive(Clone)]
pub struct ObjectRange {
    pub start: String,
    pub shard: ShardId,
}

/// Immutable key routing for one dataset. Each owner serves its assigned logical range.
pub struct RangeObjects {
    dataset: DatasetId,
    ranges: Vec<ObjectRange>,
    end: Option<String>,
    owners: Arc<OwnerMap<Arc<dyn ObjectService>>>,
}

impl RangeObjects {
    pub fn new(
        dataset: DatasetId,
        ranges: Vec<ObjectRange>,
        owners: Arc<OwnerMap<Arc<dyn ObjectService>>>,
    ) -> Result<Self> {
        Self::with_reservations(dataset, ranges, owners, &BTreeSet::new())
    }

    pub fn with_reservations(
        dataset: DatasetId,
        ranges: Vec<ObjectRange>,
        owners: Arc<OwnerMap<Arc<dyn ObjectService>>>,
        reserved: &BTreeSet<ShardId>,
    ) -> Result<Self> {
        Self::validate_layout_with_reservations(&ranges, &owners, reserved)?;
        Ok(Self {
            dataset,
            ranges,
            end: None,
            owners,
        })
    }

    /// Replace one owner in a new snapshot while retaining other owners and their connections.
    pub fn with_replaced_owner(
        &self,
        shard: ShardId,
        epoch: u64,
        replacement: Arc<dyn ObjectService>,
    ) -> Result<Self> {
        if epoch < self.owners.epoch() || !self.ranges.iter().any(|range| range.shard == shard) {
            return Err(Error::InvalidArgument("invalid object owner replacement"));
        }
        let owners = self.ranges.iter().filter_map(|range| {
            let service = if range.shard == shard {
                &replacement
            } else {
                self.owners.get(range.shard)?
            };
            Some((range.shard, service.clone()))
        });
        Ok(Self {
            dataset: self.dataset,
            ranges: self.ranges.clone(),
            end: self.end.clone(),
            owners: Arc::new(OwnerMap::new(epoch, owners)?),
        })
    }

    pub fn validate_layout<T>(ranges: &[ObjectRange], owners: &OwnerMap<T>) -> Result<()> {
        Self::validate_layout_with_reservations(ranges, owners, &BTreeSet::new())
    }

    pub fn validate_layout_with_reservations<T>(
        ranges: &[ObjectRange],
        owners: &OwnerMap<T>,
        reserved: &BTreeSet<ShardId>,
    ) -> Result<()> {
        if ranges.first().is_none_or(|first| !first.start.is_empty())
            || ranges.windows(2).any(|pair| pair[0].start >= pair[1].start)
        {
            return Err(Error::InvalidArgument(
                "object ranges must start at the empty key and increase strictly",
            ));
        }
        let mut shards = BTreeSet::new();
        for range in ranges {
            if range.start.len() > MAX_KEY_BYTES
                || range.shard.0 >= 65_536
                || owners.get(range.shard).is_none() != reserved.contains(&range.shard)
                || !shards.insert(range.shard)
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate object range owner",
                ));
            }
        }
        Ok(())
    }

    /// Serve one owner range through the same checked object interface.
    ///
    /// The backing namespace must already contain only the assigned keys for the dataset.
    pub fn scoped_owner(
        epoch: u64,
        dataset: DatasetId,
        start: String,
        end: Option<String>,
        owner: Arc<dyn ObjectService>,
    ) -> Result<Self> {
        Self::validate_scope(&start, end.as_deref())?;
        let shard = ShardId(0);
        Ok(Self {
            dataset,
            ranges: vec![ObjectRange { start, shard }],
            end,
            owners: Arc::new(OwnerMap::new(epoch, [(shard, owner)])?),
        })
    }

    pub fn validate_scope(start: &str, end: Option<&str>) -> Result<()> {
        if start.len() > MAX_KEY_BYTES
            || end.is_some_and(|end| end <= start || end.len() > MAX_KEY_BYTES)
        {
            return Err(Error::InvalidArgument("invalid object owner scope"));
        }
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.owners.epoch()
    }

    fn check_dataset(&self, dataset: DatasetId) -> Result<()> {
        if self.dataset != dataset {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn index(&self, key: &str) -> usize {
        self.ranges
            .partition_point(|range| range.start.as_str() <= key)
            - 1
    }

    fn target(&self, dataset: DatasetId, key: &str) -> Result<ShardId> {
        self.check_dataset(dataset)?;
        if key.is_empty() || key.len() > MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("invalid object key length"));
        }
        if !self.contains(key) {
            return Err(Error::NotFound);
        }
        Ok(self.ranges[self.index(key)].shard)
    }

    fn contains(&self, key: &str) -> bool {
        key >= self.ranges[0].start.as_str() && self.end.as_deref().is_none_or(|end| key < end)
    }

    fn owner(&self, shard: ShardId) -> Result<&Arc<dyn ObjectService>> {
        self.owners.get(shard).ok_or_else(|| {
            Error::ResourceExhausted("object range is awaiting owner placement".into())
        })
    }

    fn route(&self, dataset: DatasetId, key: &str) -> Result<&Arc<dyn ObjectService>> {
        self.owner(self.target(dataset, key)?)
    }

    fn publication_for(&self, request: &PublicationRequest) -> Result<&dyn ObjectPublication> {
        self.route(request.dataset_id, &request.key)?
            .publication()
            .ok_or(Error::InvalidArgument(
                "owner does not support durable object publication",
            ))
    }

    fn validate_page(
        &self,
        index: usize,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        page: &ObjectPage,
    ) -> Result<()> {
        let lower = self.ranges[index].start.as_str();
        let upper = self
            .ranges
            .get(index + 1)
            .map(|range| range.start.as_str())
            .or(self.end.as_deref());
        let mut previous = after;
        if page.objects.len() > limit {
            return Err(Error::Corruption(
                "range owner exceeded object page limit".into(),
            ));
        }
        for object in &page.objects {
            let key = object.key.as_str();
            if object.dataset_id != self.dataset
                || key.is_empty()
                || key.len() > MAX_KEY_BYTES
                || object.application_metadata.len() > model::MAX_APPLICATION_METADATA_BYTES
                || !key.starts_with(prefix)
                || key < lower
                || upper.is_some_and(|upper| key >= upper)
                || previous.is_some_and(|previous| key <= previous)
            {
                return Err(Error::Corruption(
                    "range owner returned an invalid object page".into(),
                ));
            }
            previous = Some(key);
        }
        if let Some(cursor) = page.next_cursor.as_deref()
            && page.objects.last().map(|object| object.key.as_str()) != Some(cursor)
        {
            return Err(Error::Corruption(
                "range owner returned an invalid list cursor".into(),
            ));
        }
        Ok(())
    }
}

impl ObjectService for RangeObjects {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some(self.route(dataset, key).and_then(|owner| {
            shard::read(
                owner,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )
        }))
    }
    fn open_whole_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some(self.route(dataset, key).and_then(|owner| {
            shard::read_whole(
                owner,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )
        }))
    }

    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.route(object.dataset_id, &object.key)
            .ok()?
            .verified_frames(object)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let object = self.route(dataset, key)?.head_object(dataset, key)?;
        validate_object(dataset, key, object)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let object = self
            .route(dataset, key)?
            .put_object(dataset, key, input, condition, metadata)?;
        validate_object(dataset, key, object)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let object = self
            .route(dataset, key)?
            .put_object_bytes(dataset, key, input, condition, metadata)?;
        validate_object(dataset, key, object)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: contracts::puts::VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let object = self
            .route(dataset, key)?
            .put_verified_buffered(dataset, key, input, condition, metadata)?;
        validate_object(dataset, key, object)
    }
    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.route(dataset, key)?
            .clone()
            .prepare_put(dataset, key, bytes)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.route(object.dataset_id, &object.key)?
            .get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.route(dataset, key)?
            .delete_object(dataset, key, condition)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        let shard = self.target(dataset, source)?;
        if shard != self.target(dataset, target)? {
            return Err(Error::InvalidArgument(
                "cross-owner rename requires atomic coordination",
            ));
        }
        self.owner(shard)?.rename_object(dataset, source, target)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.check_dataset(dataset)?;
        if !(1..=MAX_OBJECT_BATCH).contains(&limit)
            || prefix.len() > MAX_KEY_BYTES
            || after.is_some_and(|after| after.len() > MAX_KEY_BYTES)
        {
            return Err(Error::InvalidArgument("invalid object list bounds"));
        }
        let after = after.filter(|after| !after.is_empty());
        let start = after
            .unwrap_or_default()
            .max(prefix)
            .max(self.ranges[0].start.as_str());
        let mut objects = Vec::new();
        if !self.contains(start) || !start.starts_with(prefix) {
            return Ok(ObjectPage {
                objects,
                next_cursor: None,
            });
        }

        let first = self.index(start);
        let mut more = false;
        for (offset, range) in self.ranges[first..].iter().enumerate() {
            if offset != 0 && !range.start.starts_with(prefix) {
                break;
            }
            let Some(owner) = self.owners.get(range.shard) else {
                // No route has ever accepted mutations for this interval.
                continue;
            };
            let cursor = after.filter(|after| *after >= range.start.as_str());
            // At a full boundary, look ahead for one real matching key before emitting a cursor.
            let remaining = limit - objects.len();
            let batch = remaining.max(1);
            let page = owner.list_objects(dataset, prefix, cursor, batch)?;
            self.validate_page(first + offset, prefix, cursor, batch, &page)?;
            if remaining == 0 {
                if !page.objects.is_empty() {
                    more = true;
                    break;
                }
            } else {
                objects.extend(page.objects);
                if page.next_cursor.is_some() {
                    more = true;
                    break;
                }
            }
        }
        let next_cursor = objects
            .last()
            .filter(|_| more)
            .map(|object| object.key.clone());
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
}

impl ObjectPublication for RangeObjects {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.publication_for(request)?
            .lookup_publication(request)?
            .map(|object| validate_object(request.dataset_id, &request.key, object))
            .transpose()
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let object = self
            .publication_for(request)?
            .put_object_once(request, input)?;
        validate_object(request.dataset_id, &request.key, object)
    }
}

fn validate_object(dataset: DatasetId, key: &str, object: ObjectInfo) -> Result<ObjectInfo> {
    if object.dataset_id != dataset || object.key != key {
        return Err(Error::Corruption(
            "range owner returned a different object".into(),
        ));
    }
    if object.application_metadata.len() > model::MAX_APPLICATION_METADATA_BYTES {
        return Err(Error::Corruption(
            "range owner exceeded object metadata limit".into(),
        ));
    }
    Ok(object)
}
