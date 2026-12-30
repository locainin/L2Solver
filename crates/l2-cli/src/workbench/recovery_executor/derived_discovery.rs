//! Carry validated TCP context through derived byte generations

mod drain;
mod slots;
mod spans;
mod state;

pub(super) use spans::{RecordSpan, RecordSpans};
pub(super) use state::{DerivedDiscovery, DerivedFramingCohort, MaterializedFrameRegistration};
