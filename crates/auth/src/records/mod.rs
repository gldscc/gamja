use crate::{
    Authority,
    table_store::{AuthRecordMutation, AuthTable, RecordCondition},
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub(crate) const PREFIX: &str = "auth/v1/";
pub(crate) const MASTER: &str = "auth/v1/master";
const COUNTERS: &str = "auth/v1/counters";
pub(crate) const MAX_RECORD: usize = 60 * 1024;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counters {
    sessions: u64,
    credentials: u64,
    #[serde(default)]
    dav_credentials: u64,
    flows: u64,
}
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Session,
    Credential,
    DavCredential,
    Flow,
}
impl Kind {
    pub(crate) fn ttl_prefix(self) -> Option<&'static str> {
        match self {
            Kind::Session => Some("session"),
            Kind::Flow => Some("flow"),
            Kind::Credential => Some("credential"),
            Kind::DavCredential => Some("davcredential"),
        }
    }
}
impl Counters {
    fn value(&mut self, kind: Kind) -> &mut u64 {
        match kind {
            Kind::Session => &mut self.sessions,
            Kind::Credential => &mut self.credentials,
            Kind::DavCredential => &mut self.dav_credentials,
            Kind::Flow => &mut self.flows,
        }
    }
}

/// Credential-authority boot: create the master secret and counters on first start, then load them.
pub(crate) async fn initialize(store: AuthTable) -> Result<[u8; 32]> {
    tokio::task::spawn_blocking(move || {
        if store.load(MASTER)?.is_none() {
            if !store.list(PREFIX, None, 1)?.keys.is_empty() && store.load(MASTER)?.is_none() {
                return Err(Error::Corruption(
                    "authority master key missing from existing state".into(),
                ));
            }
            let mut key = [0; 32];
            getrandom::fill(&mut key).map_err(Error::backend)?;
            let mut record = model::binary::Magic::AuthMasterKey.as_bytes().to_vec();
            record.extend_from_slice(&key);
            let changes = [
                AuthRecordMutation::put(MASTER, RecordCondition::Missing, record),
                AuthRecordMutation::put(
                    COUNTERS,
                    RecordCondition::Missing,
                    serde_json::to_vec(&Counters::default()).map_err(Error::backend)?,
                ),
            ];
            if let Err(error) = store.apply(&changes)
                && !matches!(error, Error::Conflict(_))
            {
                return Err(error);
            }
        }
        read_master(&store)?
            .ok_or_else(|| Error::Corruption("authority master key unavailable".into()))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authority initialization worker failed".into()))?
}

/// Stateless-verifier boot: load the master secret without ever writing `_gamja.auth.sessions`.
/// Fails closed (retryable) until the credential authority (id-vault/console) has initialized it.
pub(crate) async fn load_master(store: AuthTable) -> Result<[u8; 32]> {
    tokio::task::spawn_blocking(move || {
        read_master(&store)?.ok_or_else(|| {
            Error::ResourceExhausted(
                "auth state not initialized yet; waiting for the credential authority".into(),
            )
        })
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authority load worker failed".into()))?
}

fn read_master(store: &AuthTable) -> Result<Option<[u8; 32]>> {
    let Some(record) = store.load(MASTER)? else {
        return Ok(None);
    };
    if record.len() != 40 || &record[..8] != model::binary::Magic::AuthMasterKey.as_bytes() {
        return Err(Error::Corruption("unknown authority key format".into()));
    }
    let counts = store
        .load(COUNTERS)?
        .ok_or_else(|| Error::Corruption("authority counters missing".into()))?;
    decode::<Counters>(&counts)?;
    model::binary::read_bytes(&record[8..]).map(Some)
}
pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(Error::backend)?;
    if bytes.len() > MAX_RECORD {
        return Err(Error::InvalidArgument(
            "authority record exceeds60KiB".into(),
        ));
    }
    Ok(bytes)
}
pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_RECORD {
        return Err(Error::Corruption("oversized authority record".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid authority record".into()))
}

impl Authority {
    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        key: String,
    ) -> Result<Option<(T, Vec<u8>)>> {
        self.load(key, MAX_RECORD)
            .await?
            .map(|raw| decode(&raw).map(|value| (value, raw)))
            .transpose()
    }
    pub(crate) async fn apply(&self, changes: Vec<AuthRecordMutation>) -> Result<()> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let records = store;
            records.apply(&changes)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }
    pub(crate) async fn create_counted<T: Serialize>(
        &self,
        kind: Kind,
        key: String,
        value: &T,
        limit: u64,
    ) -> Result<()> {
        let bytes = encode(value)?;
        let mut pruned_expired = false;
        for _ in 0..5 {
            let (mut counts, raw) = self
                .json::<Counters>(COUNTERS.into())
                .await?
                .ok_or_else(|| Error::Corruption("authority counters missing".into()))?;
            let count = counts.value(kind);
            if *count >= limit {
                if !pruned_expired && kind.ttl_prefix().is_some() {
                    pruned_expired = true;
                    if self.prune_expired_for_kind(kind).await? > 0 {
                        continue;
                    }
                }
                return Err(Error::ResourceExhausted(
                    "authority record limit reached".into(),
                ));
            }
            *count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("authority count overflow".into()))?;
            let changes = vec![
                AuthRecordMutation::put(
                    COUNTERS,
                    RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    encode(&counts)?,
                ),
                AuthRecordMutation::put(key.clone(), RecordCondition::Missing, bytes.clone()),
            ];
            match self.apply(changes).await {
                Ok(()) => return Ok(()),
                Err(Error::Conflict(_)) => {
                    if self.load(key.clone(), MAX_RECORD).await?.is_some() {
                        return Err(Error::Conflict("authority record already exists".into()));
                    }
                }
                Err(error @ Error::OutcomeUnknown(_)) => {
                    if self.load(key.clone(), MAX_RECORD).await?.as_deref()
                        == Some(bytes.as_slice())
                    {
                        return Ok(());
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "authority counter contention".into(),
        ))
    }
    pub(crate) async fn delete_counted(&self, kind: Kind, key: &str, raw: &[u8]) -> Result<()> {
        for _ in 0..4 {
            let (mut counts, counter) = self
                .json::<Counters>(COUNTERS.into())
                .await?
                .ok_or_else(|| Error::Corruption("authority counters missing".into()))?;
            let count = counts.value(kind);
            *count = count
                .checked_sub(1)
                .ok_or_else(|| Error::Corruption("authority count underflow".into()))?;
            match self
                .apply(vec![
                    AuthRecordMutation::put(
                        COUNTERS,
                        RecordCondition::Revision(ChunkId::from_bytes(&counter)),
                        encode(&counts)?,
                    ),
                    AuthRecordMutation::delete(
                        key,
                        RecordCondition::Revision(ChunkId::from_bytes(raw)),
                    ),
                ])
                .await
            {
                Ok(()) => return Ok(()),
                Err(Error::Conflict(_)) => {
                    if self.load(key.into(), MAX_RECORD).await?.is_none() {
                        return Err(Error::Conflict("authority record already consumed".into()));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "authority delete contention".into(),
        ))
    }
    pub(crate) async fn list(
        &self,
        prefix: &str,
        after: Option<String>,
        limit: usize,
    ) -> Result<crate::table_store::AuthKeyPage> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let prefix = prefix.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let records = store;
            records.list(&prefix, after.as_deref(), limit)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority list worker failed".into()))?
    }
}
