//! Coordinate bounded recovery tasks and their retained evidence contexts

mod candidate;
mod checkpoint;
mod coordinator;
mod error;
mod identity;
mod lineage;
mod merge;
mod queue;
mod resources;

use super::case_refs;
pub use coordinator::RecoveryCoordinator;
pub use error::RecoveryError;
