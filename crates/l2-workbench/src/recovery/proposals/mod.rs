//! Suggest decoding steps from encoding syntax and compression headers
//!
//! The recovery scheduler uses these checks to choose plausible decoders for a byte source
//! One pass checks hexadecimal, four Base64 alphabet/padding combinations, gzip, and zlib
//! It returns recipes for the shared derivation engine, evidence for each decision, and exact
//! counts for candidates or assessment details omitted by the caller's retention budgets
//!
//! All seven checks run even when the returned lists are full, so a budget-limited report keeps
//! its omission counts accurate. The caller reserves scan work before requesting a pass
//! Recipe execution and structural artifact validation happen later in the recovery pipeline
//! A valid encoding or compression header supports an attempt; the decoded result still needs
//! its own integrity and format checks

mod assess;
mod model;
mod syntax;

#[cfg(test)]
#[path = "../../../tests/recovery/proposals/admission.rs"]
mod admission_tests;

pub(super) use assess::eligible_decisions;
pub(crate) use assess::propose_transforms_with_memory;
pub use assess::{
    observe_base64_alphabet_symbols, propose_transforms, propose_transforms_if_eligible,
    transform_proposal_operations,
};
pub(crate) use model::ProposalMemoryError;
pub use model::{
    TRANSFORM_PROPOSAL_FORMAT_VERSION, TRANSFORM_PROPOSAL_OPERATION_COUNT, TransformAssessment,
    TransformAssessmentResult, TransformEvidence, TransformIneligibility, TransformProposal,
    TransformProposalBudget, TransformProposalDisposition, TransformProposalOmissions,
    TransformProposalReport, transform_proposal_scan_work_bound,
};
