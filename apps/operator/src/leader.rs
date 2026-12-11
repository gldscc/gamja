//! `coordination.k8s.io/v1` Lease-based leader election (`gamja-operator-leader`).

use k8s_openapi::{
    api::coordination::v1::{Lease, LeaseSpec},
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta},
    jiff::Timestamp,
};
use kube::{Api, Client, api::PostParams};
use model::time::{Clock, SystemClock};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;

/// Configuration for `coordination.k8s.io/v1` Lease leader election.
#[derive(Clone, Debug)]
pub struct LeaderElectionConfig {
    pub lease_name: String,
    pub namespace: String,
    pub holder_identity: String,
    pub lease_duration: Duration,
    pub renew_period: Duration,
}

impl LeaderElectionConfig {
    pub fn lease_duration_secs(&self) -> i32 {
        i32::try_from(self.lease_duration.as_secs().max(1)).unwrap_or(i32::MAX)
    }
}

/// Outcome of a single leader-election tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElectionState {
    Leader,
    Follower,
}

/// Single-replica Lease leader elector.
pub struct LeaseElector {
    leases: Api<Lease>,
    config: LeaderElectionConfig,
    clock: Arc<dyn Clock>,
}

impl LeaseElector {
    pub fn new(client: Client, config: LeaderElectionConfig) -> Self {
        Self::with_clock(client, config, Arc::new(SystemClock))
    }

    pub fn with_clock(client: Client, config: LeaderElectionConfig, clock: Arc<dyn Clock>) -> Self {
        let leases = Api::namespaced(client, &config.namespace);
        Self {
            leases,
            config,
            clock,
        }
    }

    /// Perform one acquire/renew cycle against the Kubernetes Lease API.
    pub async fn step(&self) -> ElectionState {
        let now_ms = self.clock.now_ms();
        let now_ts = timestamp_from_ms(now_ms);
        match self.leases.get_opt(&self.config.lease_name).await {
            Ok(None) => self.try_create(now_ts).await,
            Ok(Some(existing)) => self.try_acquire_or_renew(existing, now_ms, now_ts).await,
            Err(err) => {
                model::log::warn(
                    "gamja-operator",
                    "leader election lease fetch failed",
                    &[
                        model::log::Field::str("lease", &self.config.lease_name),
                        model::log::Field::display("error", &err),
                    ],
                );
                ElectionState::Follower
            }
        }
    }

    /// Run the continuous renew/acquire loop until `shutdown` signals `true`.
    pub async fn run(self, leader_tx: watch::Sender<bool>, mut shutdown: watch::Receiver<bool>) {
        let mut is_leader = false;
        loop {
            let next = self.step().await == ElectionState::Leader;
            if next != is_leader {
                is_leader = next;
                let _ = leader_tx.send(is_leader);
                model::log::info(
                    "gamja-operator",
                    if is_leader {
                        "acquired leader lease"
                    } else {
                        "lost leader lease; standing by as follower"
                    },
                    &[
                        model::log::Field::str("lease", &self.config.lease_name),
                        model::log::Field::str("holder", &self.config.holder_identity),
                    ],
                );
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(self.config.renew_period) => {}
            }
        }
        if is_leader {
            let _ = leader_tx.send(false);
        }
    }

    async fn try_create(&self, now_ts: Timestamp) -> ElectionState {
        let lease = Lease {
            metadata: ObjectMeta {
                name: Some(self.config.lease_name.clone()),
                namespace: Some(self.config.namespace.clone()),
                ..ObjectMeta::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some(self.config.holder_identity.clone()),
                lease_duration_seconds: Some(self.config.lease_duration_secs()),
                acquire_time: Some(MicroTime(now_ts)),
                renew_time: Some(MicroTime(now_ts)),
                lease_transitions: Some(0),
                ..LeaseSpec::default()
            }),
        };
        match self.leases.create(&PostParams::default(), &lease).await {
            Ok(_) => ElectionState::Leader,
            Err(err) => {
                if !is_conflict_or_exists(&err) {
                    model::log::warn(
                        "gamja-operator",
                        "leader election lease create failed",
                        &[model::log::Field::display("error", &err)],
                    );
                }
                ElectionState::Follower
            }
        }
    }

    async fn try_acquire_or_renew(
        &self,
        mut lease: Lease,
        now_ms: u64,
        now_ts: Timestamp,
    ) -> ElectionState {
        let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
        let current_holder = spec.holder_identity.as_deref().unwrap_or("");
        if current_holder == self.config.holder_identity {
            spec.renew_time = Some(MicroTime(now_ts));
            spec.lease_duration_seconds = Some(self.config.lease_duration_secs());
            return self.replace_lease(&lease).await;
        }

        if !lease_is_expired(spec, now_ms, self.config.lease_duration) {
            return ElectionState::Follower;
        }

        spec.holder_identity = Some(self.config.holder_identity.clone());
        spec.lease_duration_seconds = Some(self.config.lease_duration_secs());
        spec.acquire_time = Some(MicroTime(now_ts));
        spec.renew_time = Some(MicroTime(now_ts));
        spec.lease_transitions = Some(spec.lease_transitions.unwrap_or(0).saturating_add(1));
        self.replace_lease(&lease).await
    }

    async fn replace_lease(&self, lease: &Lease) -> ElectionState {
        match self
            .leases
            .replace(&self.config.lease_name, &PostParams::default(), lease)
            .await
        {
            Ok(_) => ElectionState::Leader,
            Err(err) => {
                if !is_conflict_or_exists(&err) {
                    model::log::warn(
                        "gamja-operator",
                        "leader election lease update failed",
                        &[model::log::Field::display("error", &err)],
                    );
                }
                ElectionState::Follower
            }
        }
    }
}

fn lease_is_expired(spec: &LeaseSpec, now_ms: u64, default_duration: Duration) -> bool {
    if spec
        .holder_identity
        .as_deref()
        .is_none_or(|holder| holder.is_empty())
    {
        return true;
    }
    let Some(renew) = spec.renew_time.as_ref() else {
        return true;
    };
    let renew_ms = u64::try_from(renew.0.as_millisecond()).unwrap_or(0);
    let duration_ms = spec
        .lease_duration_seconds
        .filter(|&secs| secs > 0)
        .and_then(|secs| u64::try_from(secs).ok())
        .map_or_else(
            || u64::try_from(default_duration.as_millis()).unwrap_or(15_000),
            |secs| secs.saturating_mul(1000),
        );
    now_ms >= renew_ms.saturating_add(duration_ms)
}

fn timestamp_from_ms(ms: u64) -> Timestamp {
    let signed = i64::try_from(ms).unwrap_or(i64::MAX);
    Timestamp::from_millisecond(signed).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn is_conflict_or_exists(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(resp) if resp.code == 409)
}
