//! Recheck frozen structural schemas and their exact family memberships

mod capture;
mod verify;

pub(in crate::workbench::recovery_executor::relational::record_gate) use capture::capture_evidence;
pub(in crate::workbench::recovery_executor::relational) use capture::{
    StructuralEvidence, StructuralWitness, capture_witness,
};
pub(in crate::workbench::recovery_executor::relational) use verify::{verify, verify_witness};
