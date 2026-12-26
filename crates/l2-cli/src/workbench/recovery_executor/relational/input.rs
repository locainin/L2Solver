// Collect session-relative transform samples without erasing transport provenance

mod admission;
mod collect;

#[cfg(test)]
use super::super::{framing_discovery::FramingDiscoveryPlan, peer_cohort::PeerCohort};
#[cfg(test)]
use super::{
    RawRelationalRunInput, RecoveryExecutionError, RelationalCohortKey, RelationalLane,
    SampleCohort, StoredSample, operational,
};
#[cfg(test)]
use admission::incremental_allocation_failed;
#[cfg(test)]
use collect::{CollectedRawSamples, collect_raw_samples};
#[cfg(test)]
use l2_workbench::{
    evidence::Case,
    protocol::{Direction, MessageContext},
};

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_relational/input.rs"]
mod tests;
