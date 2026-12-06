#![forbid(unsafe_code)]
//! Per-hook circuit breaker (`Closed` -> `Open` -> `HalfOpen` -> `Closed`).

/// Current circuit breaker state for a single webhook target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open { opened_at_ms: u64 },
    HalfOpen { probe_in_flight: bool },
}

/// Configuration for per-hook circuit breaking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub cooldown_ms: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown_ms: 30_000,
        }
    }
}

/// Explicit state-machine inputs for [`CircuitBreaker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CircuitEvent {
    Request { now_ms: u64 },
    Success,
    Failure { now_ms: u64 },
}

/// Deterministic per-hook circuit breaker state machine.
#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    state: CircuitState,
    consecutive_failures: u32,
    probe_started_at_ms: Option<u64>,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config: CircuitBreakerConfig {
                failure_threshold: config.failure_threshold.max(1),
                cooldown_ms: config.cooldown_ms,
            },
            state: CircuitState::Closed,
            consecutive_failures: 0,
            probe_started_at_ms: None,
        }
    }

    pub fn state(&self) -> CircuitState {
        self.state
    }

    /// Evaluate whether a delivery attempt is admitted at `now_ms`, advancing the state machine.
    pub fn allow_request(&mut self, now_ms: u64) -> bool {
        self.step(CircuitEvent::Request { now_ms })
    }

    /// Record a successful delivery, transitioning the state machine back to [`CircuitState::Closed`].
    pub fn record_success(&mut self) {
        self.step(CircuitEvent::Success);
    }

    /// Record a failed delivery at `now_ms`, tripping or re-opening the circuit as needed.
    pub fn record_failure(&mut self, now_ms: u64) {
        self.step(CircuitEvent::Failure { now_ms });
    }

    /// Release an in-flight `HalfOpen` probe lease (e.g., on cancelled task or pre-send error)
    /// so the circuit cannot wedge permanently in `HalfOpen { probe_in_flight: true }`.
    pub fn release_probe(&mut self) {
        if matches!(
            self.state,
            CircuitState::HalfOpen {
                probe_in_flight: true
            }
        ) {
            self.state = CircuitState::HalfOpen {
                probe_in_flight: false,
            };
            self.probe_started_at_ms = None;
        }
    }

    fn step(&mut self, event: CircuitEvent) -> bool {
        match (self.state, event) {
            // Closed: admit all requests; reset failures on success; trip to Open at threshold.
            (CircuitState::Closed, CircuitEvent::Request { .. }) => true,
            (CircuitState::Closed, CircuitEvent::Success) => {
                self.consecutive_failures = 0;
                self.probe_started_at_ms = None;
                true
            }
            (CircuitState::Closed, CircuitEvent::Failure { now_ms }) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= self.config.failure_threshold {
                    self.transition_open(now_ms);
                }
                false
            }

            // Open: reject until cooldown elapses, then transition Open -> HalfOpen(probe_in_flight=true).
            (CircuitState::Open { opened_at_ms }, CircuitEvent::Request { now_ms }) => {
                if now_ms.saturating_sub(opened_at_ms) >= self.config.cooldown_ms {
                    self.state = CircuitState::HalfOpen {
                        probe_in_flight: true,
                    };
                    self.probe_started_at_ms = Some(now_ms);
                    true
                } else {
                    false
                }
            }
            (CircuitState::Open { .. }, CircuitEvent::Success) => {
                self.transition_closed();
                true
            }
            (CircuitState::Open { .. }, CircuitEvent::Failure { now_ms }) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.transition_open(now_ms);
                false
            }

            // HalfOpen: allow one probe (reclaiming stale leases past cooldown); success closes circuit.
            (
                CircuitState::HalfOpen {
                    probe_in_flight: false,
                },
                CircuitEvent::Request { now_ms },
            ) => {
                self.state = CircuitState::HalfOpen {
                    probe_in_flight: true,
                };
                self.probe_started_at_ms = Some(now_ms);
                true
            }
            (
                CircuitState::HalfOpen {
                    probe_in_flight: true,
                },
                CircuitEvent::Request { now_ms },
            ) => {
                let stale = self.probe_started_at_ms.is_some_and(|started| {
                    now_ms.saturating_sub(started) >= self.config.cooldown_ms.max(1)
                });
                if stale {
                    self.probe_started_at_ms = Some(now_ms);
                    true
                } else {
                    false
                }
            }
            (CircuitState::HalfOpen { .. }, CircuitEvent::Success) => {
                self.transition_closed();
                true
            }
            (CircuitState::HalfOpen { .. }, CircuitEvent::Failure { now_ms }) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.transition_open(now_ms);
                false
            }
        }
    }

    fn transition_closed(&mut self) {
        self.consecutive_failures = 0;
        self.probe_started_at_ms = None;
        self.state = CircuitState::Closed;
    }

    fn transition_open(&mut self, opened_at_ms: u64) {
        self.probe_started_at_ms = None;
        self.state = CircuitState::Open { opened_at_ms };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_state_machine_transitions() {
        let mut cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            cooldown_ms: 1_000,
        });
        assert_eq!(cb.state(), CircuitState::Closed);
        assert!(cb.allow_request(100));

        cb.record_failure(200);
        assert_eq!(cb.state(), CircuitState::Closed);
        cb.record_failure(300);
        assert_eq!(cb.state(), CircuitState::Open { opened_at_ms: 300 });

        assert!(!cb.allow_request(1_299));
        assert!(cb.allow_request(1_300));
        assert_eq!(
            cb.state(),
            CircuitState::HalfOpen {
                probe_in_flight: true
            }
        );
        // Second concurrent probe is rejected while probe_in_flight is true.
        assert!(!cb.allow_request(1_301));

        // Probe failure re-opens immediately.
        cb.record_failure(1_350);
        assert_eq!(
            cb.state(),
            CircuitState::Open {
                opened_at_ms: 1_350
            }
        );

        // Cooldown elapses again -> probe succeeds -> Closed.
        assert!(cb.allow_request(2_350));
        cb.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn half_open_recovers_from_aborted_or_stale_probe_without_wedging() {
        let mut cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            cooldown_ms: 1_000,
        });
        cb.record_failure(100);
        assert_eq!(cb.state(), CircuitState::Open { opened_at_ms: 100 });

        // Probe enters HalfOpen(probe_in_flight=true), then is released before reporting outcome.
        assert!(cb.allow_request(1_100));
        assert_eq!(
            cb.state(),
            CircuitState::HalfOpen {
                probe_in_flight: true
            }
        );
        cb.release_probe();
        assert_eq!(
            cb.state(),
            CircuitState::HalfOpen {
                probe_in_flight: false
            }
        );

        // Subsequent probe is admitted immediately and closes circuit on success.
        assert!(cb.allow_request(1_105));
        cb.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);

        // Stale in-flight probe lease past cooldown is also reclaimed instead of wedging forever.
        cb.record_failure(2_000);
        assert!(cb.allow_request(3_000));
        assert!(!cb.allow_request(3_500));
        assert!(cb.allow_request(4_000));
        cb.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
    }
}
