//! Bounded structural artifact validation over DER, PNG, ZIP, PE, and ELF parsers

mod classify;
mod engine;
#[cfg(test)]
#[path = "../../../tests/artifact/validator_memory_internal.rs"]
mod memory_tests;
mod model;

pub use model::{
    ArtifactBoundaryEvidence, ArtifactResourceOmissionReason, ArtifactStructure,
    ArtifactValidationFailure, ArtifactValidationFormat, ArtifactValidationOutcome,
    ArtifactValidationPolicy, ArtifactValidationPolicyError, ArtifactValidator,
};
