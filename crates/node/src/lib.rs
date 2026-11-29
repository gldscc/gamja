#![forbid(unsafe_code)]
//! Embedded local owner. Coarse calls retain existing service conditions and durability.
mod block;
mod objects;
mod owner;
pub use block::{BlockFrontend, BlockRoute, RoutedBlockSpan};
pub use objects::{LocalObjects, ObjectRange, RangeObjects};
pub use owner::Owner;
