#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "integration/support/mod.rs"]
mod support;

#[path = "integration/admission.rs"]
mod admission;
#[path = "integration/bounded_threads.rs"]
mod bounded_threads;
#[path = "integration/cloning.rs"]
mod cloning;
#[path = "integration/commits.rs"]
mod commits;
#[path = "integration/deadline_h2.rs"]
mod deadline_h2;
#[path = "integration/ecr.rs"]
mod ecr;
#[path = "integration/fastcdc_range_projection.rs"]
mod fastcdc_range_projection;
#[path = "integration/finish_reads.rs"]
mod finish_reads;
#[path = "integration/conformance/manifests.rs"]
mod manifests;
#[path = "integration/parallel.rs"]
mod parallel;
#[path = "integration/preflight.rs"]
mod preflight;
#[path = "integration/conformance/uploads.rs"]
mod uploads;
