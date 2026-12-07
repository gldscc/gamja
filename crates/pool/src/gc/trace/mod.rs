pub mod extent_roots;
mod mark;
mod roots;
mod survey;

pub use extent_roots::{
    BlockExtentRootVisitor, BranchExtentRootVisitor, FilesExtentRootVisitor,
    ObjectsExtentRootVisitor, WormExtentRootVisitor, default_pool_extent_visitors,
    trace_snapshot_extent_roots,
};
pub(super) use roots::{TracePolicy, live_set};
pub(super) use survey::{SurveyMode, max_pinned_generation, survey_snapshot};
