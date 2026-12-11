//! `coordination.k8s.io/v1` Lease-based leader election (`gamja-operator-leader`).

use k8s_openapi::{
    api::coordination::v1::{Lease, LeaseSpec},
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta},
    jiff::Timestamp,
};
use kube::{Api, Client, api::PostParams};
use model::time::Clock;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until, timeout_at},
};

/// Configuration for `coordination.k8s.io/v1` Lease leader election.
#[derive(Clone, Debug)]
pub(crate) struct LeaderElectionConfig {
    pub lease_name: String,
    pub namespace: String,
    pub holder_identity: String,
    pub lease_duration: Duration,
    pub renew_period: Duration,
}

/// One term's locally enforceable deadline. Closing the channel revokes the term.
#[derive(Clone)]
pub(crate) struct Leadership(watch::Receiver<Instant>);

impl Leadership {
    pub(crate) async fn lost(&mut self) {
        loop {
            let deadline = *self.0.borrow_and_update();
            tokio::select! {
                biased;
                changed = self.0.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = sleep_until(deadline) => return,
            }
        }
    }
}

struct ObservedLease {
    resource_version: String,
    expires_at: Instant,
}

/// Single-replica Lease leader elector.
pub(crate) struct LeaseElector {
    leases: Api<Lease>,
    config: LeaderElectionConfig,
    clock: Arc<dyn Clock>,
    observed: Option<ObservedLease>,
}

impl LeaseElector {
    pub(crate) fn new(client: Client, config: LeaderElectionConfig, clock: Arc<dyn Clock>) -> Self {
        let leases = Api::namespaced(client, &config.namespace);
        Self {
            leases,
            config,
            clock,
            observed: None,
        }
    }

    /// Run the continuous renew/acquire loop until shutdown.
    pub(crate) async fn run(
        mut self,
        leader_tx: watch::Sender<Option<Leadership>>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        // Reserve part of the configured lease for follower observation and acquisition.
        let lease_seconds = self
            .config
            .lease_duration
            .saturating_sub(self.config.renew_period)
            .as_secs()
            .clamp(1, i32::MAX as u64) as i32;
        let lease_ttl = Duration::from_secs(lease_seconds.cast_unsigned().into());
        let renew_period = self.config.renew_period.min(lease_ttl / 2);
        let follower_period = renew_period / 2;
        let api_budget = follower_period;
        // A follower dates a version from its GET start, at most api_budget before
        // the write could have committed. Revoke local authority by that earliest expiry.
        let renewal_window = lease_ttl - api_budget;
        let mut term: Option<watch::Sender<Instant>> = None;
        let mut next_attempt = Instant::now();

        while !*shutdown.borrow() {
            let wake = term
                .as_ref()
                .map_or(next_attempt, |term| next_attempt.min(*term.borrow()));
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                () = sleep_until(wake) => {}
            }

            let started = Instant::now();
            if term.as_ref().is_some_and(|term| started >= *term.borrow()) {
                self.revoke(&mut term, &leader_tx);
            }
            let new_deadline = started + renewal_window;
            let call_deadline = started + api_budget;
            let api_deadline = term
                .as_ref()
                .map_or(call_deadline, |term| call_deadline.min(*term.borrow()));
            let result = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = timeout_at(
                    api_deadline,
                    self.try_claim(lease_seconds, lease_ttl, started, api_deadline),
                ) => result,
            };

            match result {
                Ok(Ok(true)) if Instant::now() < api_deadline => {
                    if let Some(term) = &term {
                        term.send_replace(new_deadline);
                    } else {
                        let (tx, rx) = watch::channel(new_deadline);
                        term = Some(tx);
                        leader_tx.send_replace(Some(Leadership(rx)));
                        self.log_leadership("acquired leader lease");
                    }
                }
                result => {
                    self.revoke(&mut term, &leader_tx);
                    if let Ok(Err(err)) = result
                        && !matches!(&err, kube::Error::Api(response) if response.code == 409)
                    {
                        model::log::warn(
                            "gamja-operator",
                            "leader election lease request failed",
                            &[model::log::Field::display("error", &err)],
                        );
                    }
                }
            }

            let now = Instant::now();
            // Schedule from request start so response latency cannot accumulate between polls.
            next_attempt = started
                + if term.is_some() {
                    renew_period
                } else {
                    follower_period
                };
            if term.is_none()
                && let Some(observed) = &self.observed
                && observed.expires_at > now
            {
                next_attempt = next_attempt.min(observed.expires_at);
            }
        }
        self.revoke(&mut term, &leader_tx);
    }

    fn revoke(
        &self,
        term: &mut Option<watch::Sender<Instant>>,
        leader_tx: &watch::Sender<Option<Leadership>>,
    ) {
        if term.take().is_some() {
            leader_tx.send_replace(None);
            self.log_leadership("lost leader lease; standing by as follower");
        }
    }

    fn log_leadership(&self, message: &str) {
        model::log::info(
            "gamja-operator",
            message,
            &[
                model::log::Field::str("lease", &self.config.lease_name),
                model::log::Field::str("holder", &self.config.holder_identity),
            ],
        );
    }

    async fn try_claim(
        &mut self,
        lease_seconds: i32,
        lease_ttl: Duration,
        started: Instant,
        api_deadline: Instant,
    ) -> kube::Result<bool> {
        let existing = self.leases.get_opt(&self.config.lease_name).await?;
        if Instant::now() >= api_deadline {
            return Ok(false);
        }
        // Wall time is recorded for Lease inspection only.
        let now_ts = MicroTime(timestamp_from_ms(self.clock.now_ms()));
        let Some(mut lease) = existing else {
            self.observed = None;
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(self.config.lease_name.clone()),
                    namespace: Some(self.config.namespace.clone()),
                    ..ObjectMeta::default()
                },
                spec: Some(LeaseSpec {
                    holder_identity: Some(self.config.holder_identity.clone()),
                    lease_duration_seconds: Some(lease_seconds),
                    acquire_time: Some(now_ts.clone()),
                    renew_time: Some(now_ts),
                    lease_transitions: Some(0),
                    ..LeaseSpec::default()
                }),
            };
            self.leases.create(&PostParams::default(), &lease).await?;
            return Ok(true);
        };

        let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
        let holder = spec.holder_identity.as_deref().unwrap_or("");
        // Every replacement must be conditional, including renewal by the current holder.
        let Some(version) = lease.metadata.resource_version.as_deref() else {
            return Ok(false);
        };
        if holder != self.config.holder_identity {
            // Each successful write changes resourceVersion, even with a frozen or skewed clock.
            if !holder.is_empty()
                && !self.observed_expired(version, spec.lease_duration_seconds, lease_ttl, started)
            {
                return Ok(false);
            }
            spec.holder_identity = Some(self.config.holder_identity.clone());
            spec.acquire_time = Some(now_ts.clone());
            spec.lease_transitions = Some(spec.lease_transitions.unwrap_or(0).saturating_add(1));
        }
        spec.renew_time = Some(now_ts);
        spec.lease_duration_seconds = Some(lease_seconds);
        self.leases
            .replace(&self.config.lease_name, &PostParams::default(), &lease)
            .await?;
        self.observed = None;
        Ok(true)
    }

    fn observed_expired(
        &mut self,
        version: &str,
        lease_seconds: Option<i32>,
        fallback: Duration,
        started: Instant,
    ) -> bool {
        let now = Instant::now();
        if let Some(observed) = &self.observed
            && observed.resource_version == version
        {
            return now >= observed.expires_at;
        }
        let ttl = lease_seconds
            .filter(|seconds| *seconds > 0)
            .map_or(fallback, |seconds| {
                Duration::from_secs(seconds.cast_unsigned().into())
            });
        self.observed = Some(ObservedLease {
            resource_version: version.to_owned(),
            expires_at: started + ttl,
        });
        false
    }
}

fn timestamp_from_ms(ms: u64) -> Timestamp {
    let signed = i64::try_from(ms).unwrap_or(i64::MAX);
    Timestamp::from_millisecond(signed).unwrap_or(Timestamp::UNIX_EPOCH)
}
