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
    match propose_inner(
        decisions(input, budget.max_candidates),
        budget,
        &mut Unrestricted,
    ) {
        Ok(report) => report,
        Err(never) => match never {},
    }
}

/// Return the full assessment report only if at least one candidate is eligible
///
/// A zero candidate budget still produces a report when a valid recipe was omitted.
/// A negative result lets the caller retain a counter instead of individual rejections
#[must_use]
pub fn propose_transforms_if_eligible(
    input: &[u8],
    budget: TransformProposalBudget,
) -> Option<TransformProposalReport> {
    let assessed = eligible_decisions(input, budget.max_candidates)?;
    let report = match propose_inner(assessed, budget, &mut Unrestricted) {
        Ok(report) => report,
        Err(never) => match never {},
    };
    (!report.proposals.is_empty() || report.omissions.candidates != 0).then_some(report)
}

/// The caller keeps this charge until the report and its moved recipes are dropped
pub fn propose_transforms_with_memory(
    input: &[u8],
    budget: TransformProposalBudget,
    memory: &mut MemoryLease,
) -> Result<TransformProposalReport, ProposalMemoryError> {
    let mut retained = memory.try_sibling(0)?;
    let report = propose_inner(
        decisions(input, budget.max_candidates),
        budget,
        &mut Metered(&mut retained),
    )?;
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

// Discard only certain negatives before constructing per-operation assessments
pub fn eligible_decisions(
    input: &[u8],
    max_candidates: usize,
) -> Option<impl Iterator<Item = TransformAssessment> + '_> {
    if input.len() < 2 {
        return None;
    }
    let scan = SyntaxScan::scan(input);
    scan.may_match(input)
        .then(|| decisions_with_scan(input, Some(scan), max_candidates))
}

// Frame screening and retained reports share candidate order, alias handling and limits
fn decisions(
    input: &[u8],
    max_candidates: usize,
) -> impl Iterator<Item = TransformAssessment> + '_ {
    let syntax_scan = (!input.is_empty()).then(|| SyntaxScan::scan(input));
    decisions_with_scan(input, syntax_scan, max_candidates)
}

fn decisions_with_scan(
    input: &[u8],
    syntax_scan: Option<SyntaxScan>,
    max_candidates: usize,
) -> impl Iterator<Item = TransformAssessment> + '_ {
    let mut unique_eligible_count = 0_usize;
    let mut base64_representative = None;

    // This fixed candidate list is the complete supported search space
    candidate_kinds().into_iter().map(move |candidate| {
        let operation = candidate.operation();
        let eligibility = assess(input, syntax_scan.as_ref(), candidate);
        let result = match eligibility {
            Ok(evidence) => {
                let representative = match candidate {
                    CandidateKind::Base64 { .. } => base64_representative.clone(),
                    CandidateKind::Hex | CandidateKind::Gzip | CandidateKind::Zlib => None,
                };
                let disposition = representative.map_or_else(
                    || {
                        if matches!(candidate, CandidateKind::Base64 { .. }) {
                            base64_representative = Some(operation.clone());
                        }
                        unique_eligible_count += 1;
                        if unique_eligible_count <= max_candidates {
                            TransformProposalDisposition::Proposed
                        } else {
                            TransformProposalDisposition::OmittedByCandidateBudget
                        }
                    },
                    // Shared alphabet bytes and complete quartets decode equally across aliases
                    |representative| TransformProposalDisposition::AliasOf { representative },
                );
                TransformAssessmentResult::Eligible {
                    evidence,
                    disposition,
                }
            }
            Err(reason) => TransformAssessmentResult::Ineligible { reason },
        };

        TransformAssessment { operation, result }
    })
}

fn propose_inner<A: VectorAdmission>(
    assessed: impl IntoIterator<Item = TransformAssessment>,
    budget: TransformProposalBudget,
    admission: &mut A,
) -> Result<TransformProposalReport, A::Error> {
    let mut proposals = Vec::new();
    let mut assessments = Vec::new();
    let mut omitted_candidates = 0;
    for assessment in assessed {
        if let TransformAssessmentResult::Eligible {
            evidence,
            disposition,
        } = &assessment.result
        {
            match disposition {
                TransformProposalDisposition::Proposed => {
                    let mut steps = Vec::new();
                    admission.reserve_one(&mut steps)?;
                    steps.push(assessment.operation.clone());
                    admission.reserve_one(&mut proposals)?;
                    proposals.push(TransformProposal {
                        recipe: Recipe {
                            steps,
                            constraints: Vec::new(),
                        },
                        evidence: evidence.clone(),
                    });
                }
                TransformProposalDisposition::OmittedByCandidateBudget => omitted_candidates += 1,
                TransformProposalDisposition::AliasOf { .. } => {}
            }
        }
        // Candidate generation continues after the report budget so omitted counts stay exact
        if assessments.len() < budget.max_reports {
            admission.reserve_one(&mut assessments)?;
            assessments.push(assessment);
        }
    }

    Ok(TransformProposalReport {
        omissions: TransformProposalOmissions {
            candidates: omitted_candidates,
            reports: TRANSFORM_PROPOSAL_OPERATION_COUNT - assessments.len(),
        },
        proposals,
        assessments,
    })
}
