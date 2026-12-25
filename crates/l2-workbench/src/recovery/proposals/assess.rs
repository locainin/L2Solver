use super::{
    model::{
        ProposalMemoryError, TRANSFORM_PROPOSAL_OPERATION_COUNT, TransformAssessment,
        TransformAssessmentResult, TransformProposal, TransformProposalBudget,
        TransformProposalDisposition, TransformProposalOmissions, TransformProposalReport,
    },
    syntax::{SyntaxScan, assess},
};
use crate::{
    allocation::{Metered, Unrestricted, VectorAdmission},
    derivation::{Base64Alphabet, Base64Padding, Operation, Recipe},
    job::MemoryLease,
};

/// Propose only complete hexadecimal, Base64, gzip, or zlib syntax candidates
///
/// The operation order is fixed: hexadecimal, standard Base64 required and forbidden,
/// URL-safe Base64 required and forbidden, gzip, then zlib. Eligibility uses only full
/// hexadecimal and Base64 syntax or a complete format header. It does not decode bytes,
/// validate compressed bodies, rank candidates, or infer keys and bytewise transforms
#[must_use]
pub fn propose_transforms(
    input: &[u8],
    budget: TransformProposalBudget,
) -> TransformProposalReport {
    match propose_inner(input, budget, &mut Unrestricted) {
        Ok(report) => report,
        Err(never) => match never {},
    }
}

/// The caller keeps this charge until the report and its moved recipes are dropped
pub fn propose_transforms_with_memory(
    input: &[u8],
    budget: TransformProposalBudget,
    memory: &mut MemoryLease,
) -> Result<TransformProposalReport, ProposalMemoryError> {
    let mut retained = memory.try_sibling(0)?;
    let report = propose_inner(input, budget, &mut Metered(&mut retained))?;
    memory.absorb(retained);
    Ok(report)
}

/// Update Base64 alphabet-symbol observations using SIMD byte search, skipping already-seen sets
pub fn observe_base64_alphabet_symbols(
    bytes: &[u8],
    standard_symbols: &mut bool,
    url_symbols: &mut bool,
) {
    if !*standard_symbols {
        *standard_symbols = memchr::memchr2(b'+', b'/', bytes).is_some();
    }
    if !*url_symbols {
        *url_symbols = memchr::memchr2(b'-', b'_', bytes).is_some();
    }
}

/// Return the exact ordered operation templates considered by proposal discovery
pub fn transform_proposal_operations() -> impl Iterator<Item = Operation> {
    candidate_kinds().into_iter().map(CandidateKind::operation)
}

#[derive(Clone, Copy)]
pub(super) enum CandidateKind {
    Hex,
    Base64 {
        alphabet: Base64Alphabet,
        padding: Base64Padding,
    },
    Gzip,
    Zlib,
}

impl CandidateKind {
    const fn operation(self) -> Operation {
        match self {
            Self::Hex => Operation::HexDecode {},
            Self::Base64 { alphabet, padding } => Operation::Base64Decode { alphabet, padding },
            Self::Gzip => Operation::GzipDecompress {},
            Self::Zlib => Operation::ZlibDecompress {},
        }
    }
}

const fn candidate_kinds() -> [CandidateKind; TRANSFORM_PROPOSAL_OPERATION_COUNT] {
    [
        CandidateKind::Hex,
        CandidateKind::Base64 {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        },
        CandidateKind::Base64 {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Forbidden,
        },
        CandidateKind::Base64 {
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::Required,
        },
        CandidateKind::Base64 {
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::Forbidden,
        },
        CandidateKind::Gzip,
        CandidateKind::Zlib,
    ]
}

fn propose_inner<A: VectorAdmission>(
    input: &[u8],
    budget: TransformProposalBudget,
    admission: &mut A,
) -> Result<TransformProposalReport, A::Error> {
    let mut proposals = Vec::new();
    let mut assessments = Vec::new();
    let mut unique_eligible_count = 0_usize;
    let mut base64_representative = None;
    let mut report_count = 0_usize;
    let syntax_scan = (!input.is_empty()).then(|| SyntaxScan::scan(input));

    // This fixed candidate list is the complete supported search space
    for candidate in candidate_kinds() {
        let operation = candidate.operation();
        let eligibility = assess(input, syntax_scan.as_ref(), candidate);
        let result = match eligibility {
            Ok(evidence) => {
                let representative = match candidate {
                    CandidateKind::Base64 { .. } => base64_representative.clone(),
                    CandidateKind::Hex | CandidateKind::Gzip | CandidateKind::Zlib => None,
                };
                let disposition = if let Some(representative) = representative {
                    // Shared alphabet bytes and complete quartets decode equally across aliases
                    TransformProposalDisposition::AliasOf { representative }
                } else {
                    if matches!(candidate, CandidateKind::Base64 { .. }) {
                        base64_representative = Some(operation.clone());
                    }
                    unique_eligible_count += 1;
                    if proposals.len() < budget.max_candidates {
                        let mut steps = Vec::new();
                        admission.reserve_one(&mut steps)?;
                        steps.push(operation.clone());
                        admission.reserve_one(&mut proposals)?;
                        proposals.push(TransformProposal {
                            recipe: Recipe {
                                steps,
                                constraints: Vec::new(),
                            },
                            evidence: evidence.clone(),
                        });
                        TransformProposalDisposition::Proposed
                    } else {
                        TransformProposalDisposition::OmittedByCandidateBudget
                    }
                };
                TransformAssessmentResult::Eligible {
                    evidence,
                    disposition,
                }
            }
            Err(reason) => TransformAssessmentResult::Ineligible { reason },
        };

        report_count += 1;
        // Candidate generation continues after the report budget so omitted counts stay exact
        if assessments.len() < budget.max_reports {
            admission.reserve_one(&mut assessments)?;
            assessments.push(TransformAssessment { operation, result });
        }
    }

    Ok(TransformProposalReport {
        omissions: TransformProposalOmissions {
            candidates: unique_eligible_count - proposals.len(),
            reports: report_count - assessments.len(),
        },
        proposals,
        assessments,
    })
}
