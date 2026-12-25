//! Carry validated TCP context through derived byte generations

mod drain;
mod state;

pub(super) use state::{DerivedDiscovery, DerivedFramingCohort, MaterializedFrameRegistration};
