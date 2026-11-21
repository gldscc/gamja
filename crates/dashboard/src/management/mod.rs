//! One real blocking operation at a time, with a bounded process-local result history.
use crate::model::{CapacityAnalysis, Job};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Analyze,
    Grow {
        device: u32,
        capacity: Option<u64>,
    },
    Join {
        candidate: usize,
        capacity: Option<u64>,
    },
    Drain,
    Handoff,
    Restart,
    Replace {
        device: u32,
        candidate: usize,
        capacity: Option<u64>,
    },
    Remove {
        device: u32,
    },
}
impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Analyze => "analyze",
            Self::Grow { .. } => "grow",
            Self::Join { .. } => "join",
            Self::Drain => "drain",
            Self::Handoff => "handoff",
            Self::Restart => "restart",
            Self::Replace { .. } => "replace",
            Self::Remove { .. } => "remove",
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub confirmation: String,
    pub command: Command,
}
#[derive(Default)]
pub struct Outcome {
    pub detail: String,
    pub analysis: Option<CapacityAnalysis>,
    pub submitted: bool,
}
/// Native composition owns local paths and lifecycle. The dashboard never opens a supplied path.
pub trait Manager: Send + Sync {
    fn preview_placement(&self, _bytes: &[u8]) -> Result<Vec<u8>> {
        Err(Error::NotFound)
    }
    fn history(&self) -> Vec<Job> {
        Vec::new()
    }
    fn capabilities(&self) -> Vec<String>;
    fn candidates(&self) -> Vec<String> {
        Vec::new()
    }
    fn candidate_states(
        &self,
        _group: [u8; 16],
        _devices: &[crate::model::Device],
    ) -> Vec<crate::model::CandidateState> {
        Vec::new()
    }
    fn unapproved_devices(&self, _devices: &[crate::model::Device]) -> Vec<String> {
        Vec::new()
    }
    fn execute(
        &self,
        command: Command,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<Outcome>;
}
#[derive(Default)]
pub(crate) struct Jobs {
    pub records: VecDeque<Job>,
    pub active: bool,
    next: u64,
}
impl Jobs {
    pub fn start(&mut self, name: &str) -> Result<Job> {
        if self.active {
            return Err(Error::Conflict(
                "another management operation is running".into(),
            ));
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or(Error::ResourceExhausted("job IDs exhausted".into()))?;
        self.active = true;
        let job = Job {
            id: self.next,
            name: name.into(),
            state: "running".into(),
            progress: None,
            detail: String::new(),
            updated_at_ms: crate::provider::now_ms(),
        };
        self.records.push_front(job.clone());
        self.records.truncate(16);
        Ok(job)
    }
    pub fn finish(&mut self, id: u64, result: Result<Outcome>) {
        if let Some(job) = self.records.iter_mut().find(|j| j.id == id) {
            let (state, detail) = match result {
                Ok(o) => (if o.submitted { "submitted" } else { "complete" }, o.detail),
                Err(e) => ("failed", e.to_string()),
            };
            job.state = state.into();
            job.detail = detail.chars().take(512).collect();
            job.updated_at_ms = crate::provider::now_ms();
        }
        self.active = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operation_admission_and_history_are_bounded() {
        let mut jobs = Jobs::default();
        let first = jobs.start("analyze").unwrap();
        assert!(jobs.start("grow").is_err());
        jobs.finish(first.id, Err(Error::InvalidArgument("test failure")));
        assert_eq!(jobs.records[0].state, "failed");
        for _ in 0..30 {
            let j = jobs.start("analyze").unwrap();
            jobs.finish(j.id, Ok(Outcome::default()));
        }
        assert_eq!(jobs.records.len(), 16);
        assert!(!jobs.active);
        assert!(jobs.records.iter().all(|j| j.progress.is_none()));
    }
}
