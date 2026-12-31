//! Explicit byte transformations with bounded work and retained failure evidence

mod constraints;
mod execute;
mod identity;
mod memory;
mod model;
mod operands;
mod stream;
mod transform;

#[cfg(test)]
#[path = "../../tests/derivation/admission.rs"]
mod admission_tests;

pub(crate) use constraints::check_constraints;
pub(crate) use execute::validate_recipe_identity;
pub use execute::{
    AdmittedDerivationError, DerivationError, DerivationPreview, preview_with_limits, run,
    run_with_case, run_with_limits, run_with_memory, run_with_selected_input,
};
pub(crate) use identity::OperationIdentity;
pub use model::{
    AesGcmTagLayout, Base64Alphabet, Base64Padding, BitRemainder, ChecksumByteOrder, Constraint,
    ConstraintFailure, ConstraintReport, ConstraintStatus, CounterByteOrder, CounterWidth,
    DEFAULT_MAX_WORK_BYTES, DerivationLimits, DerivationReport, DerivationStatus, HexCase,
    MAX_CONSTRAINTS, MAX_INPUT_BYTES, MAX_INTERMEDIATE_BYTES, MAX_OUTPUT_BYTES,
    MAX_RECIPE_PARAMETER_BYTES, MAX_STEPS, OperandLocation, OperandProvenance, OperandRef,
    OperandSlot, Operation, Recipe, SecretBytes, SeedCounterOrder, StepFailure, StepReport,
    StepStatus,
};
pub(crate) use operands::has_selected_input_reference;
pub use stream::{
    STREAM_WORKSPACE_BYTES, StreamInput, StreamLimits, StreamReceipt, StreamTransformError,
    stream_transform,
};
pub use transform::{NormalizationError, normalization_work_bound, normalize_message_with_memory};
pub(crate) use transform::{
    preview_sha256_counter_xor, run_sha256_counter_xor_in_place, select_bit_plane_chunks,
    sha256_counter_xor_work, validate_sha256_counter_xor_capacity,
};
