//! Embedded local owner. Coarse calls retain existing service conditions and durability.
mod objects;
mod owner;
pub use objects::LocalObjects;
pub use owner::Owner;
