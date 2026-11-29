#![allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "integration/admission.rs"]
mod admission;
#[path = "integration/cloning.rs"]
mod cloning;
#[path = "integration/commits.rs"]
mod commits;
#[path = "integration/conformance.rs"]
mod conformance;
#[path = "integration/fastcdc_range_projection.rs"]
mod fastcdc_range_projection;
#[path = "integration/finish_reads.rs"]
mod finish_reads;
#[path = "integration/parallel.rs"]
mod parallel;
#[path = "integration/preflight.rs"]
mod preflight;
#[path = "integration/support/mod.rs"]
mod support;
