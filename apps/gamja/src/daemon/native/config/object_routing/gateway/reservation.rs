//! A reserved interval has no previous writer. Its first route is installed once.
use super::*;
use transport::control::{Client, Owner, Placement, Request, owner_proof};

const PREFIX: &str = "reservation/";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reservation {
    scope: Scope,
    target: Endpoint,
    pool: [u8; 16],
}

impl Reservation {
    pub(crate) fn prepare(
        current: &Settings,
        proposed: &Settings,
        limits: PeerLimits,
        control: &Client,
        placement: Placement,
    ) -> Result<(Self, ObjectClient, bool)> {
        placement.validate()?;
        let Owner {
            pool,
            address,
            epoch,
            dataset,
            start,
            end,
        } = &placement.owner;
        let (scope, target) = selected(proposed, *dataset, placement.shard)?;
        if (
            scope.start.as_str(),
            scope.end.as_deref(),
            target.address,
            target.epoch,
        ) != (start.as_str(), end.as_deref(), *address, *epoch)
        {
            return Err(conflict("candidate differs from the approved reservation"));
        }
        let reservation = Self {
            scope,
            target,
            pool: *pool,
        };
        let fresh = reservation.check(current)?;
        let (route, index) = find(proposed, *dataset, placement.shard)?;
        let client = proposed.datasets[route].ranges[index].connect(limits, proposed.epoch)?;
        if fresh {
            if client.activation_digest()?
                != Some(owner_proof(*pool, *dataset, *epoch, start, end.as_deref())?)
            {
                return Err(conflict("destination Pool or reserved owner scope differs"));
            }
            if !client
                .list_objects(DatasetId(*dataset), "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(conflict("reserved range requires an empty owner dataset"));
            }
        }
        control.call(&Request::Authorize { placement })?;
        Ok((reservation, client, fresh))
    }

    pub(crate) fn dataset(&self) -> DatasetId {
        DatasetId(self.scope.dataset)
    }

    pub(crate) fn shard(&self) -> ShardId {
        ShardId(self.scope.shard)
    }

    fn key(&self) -> String {
        format!("{PREFIX}{}/{}", self.scope.dataset, self.scope.shard)
    }

    fn check(&self, settings: &Settings) -> Result<bool> {
        let (route, index) = find(settings, self.scope.dataset, self.scope.shard)?;
        let ranges = &settings.datasets[route].ranges;
        let actual = &ranges[index];
        if actual.start != self.scope.start
            || ranges.get(index + 1).map(|range| &range.start) != self.scope.end.as_ref()
        {
            return Err(conflict("reserved range bounds have changed"));
        }
        if actual.reserved {
            if self.target.epoch < actual.epoch(settings.epoch) {
                return Err(conflict("target epoch precedes reservation"));
            }
            Ok(true)
        } else if Endpoint::from_range(actual, settings.epoch)? == self.target {
            Ok(false)
        } else {
            Err(conflict("object range already has a different owner"))
        }
    }

    pub(crate) fn install(&self, settings: &mut Settings) -> Result<()> {
        if !self.check(settings)? {
            return Ok(());
        }
        if settings.epoch < self.target.epoch {
            pin_epochs(settings, self.target.epoch);
        }
        let (route, index) = find(settings, self.scope.dataset, self.scope.shard)?;
        let range = &mut settings.datasets[route].ranges[index];
        range.reserved = false;
        set_endpoint(range, &self.target);
        Ok(())
    }

    pub(crate) fn apply(&self, records: &dyn StateStore, fresh: bool) -> Result<bool> {
        ensure_endpoint_live(records, self.target.address)?;
        let key = self.key();
        let bytes = serde_json::to_vec(self).map_err(|error| Error::Backend(Box::new(error)))?;
        if let Some(saved) = records.load(&key)? {
            return if saved.as_ref() == bytes {
                Ok(false)
            } else {
                Err(conflict(
                    "durable reservation is assigned to a different owner",
                ))
            };
        }
        if !fresh {
            return Err(conflict(
                "active routes cannot be enrolled as reserved ranges",
            ));
        }
        records.apply(&[StateMutation {
            key,
            condition: StateCondition::Missing,
            value: Some(bytes),
        }])?;
        Ok(true)
    }
}

pub(super) fn restore(mut settings: Option<&mut Settings>, records: &dyn StateStore) -> Result<()> {
    let mut after = None;
    loop {
        let page = records.list(PREFIX, after.as_deref(), contracts::state::MAX_STATE_BATCH)?;
        for key in page.keys {
            let value = records
                .load(&key)?
                .ok_or_else(|| corrupt("missing reservation record"))?;
            let reservation: Reservation = serde_json::from_slice(&value)
                .map_err(|_| corrupt("invalid reservation record"))?;
            if reservation.key() != key || reservation.pool == [0; 16] {
                return Err(corrupt("invalid reservation identity"));
            }
            reservation.target.validate()?;
            let settings = settings
                .as_deref_mut()
                .ok_or_else(|| conflict("published reservations require gateway configuration"))?;
            reservation.install(settings)?;
        }
        let Some(cursor) = page.next_cursor else {
            return Ok(());
        };
        after = Some(cursor);
    }
}
