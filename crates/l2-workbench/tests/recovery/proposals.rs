use super::{TestResult, b64, recipe};
use l2_workbench::{
    derivation::{Base64Alphabet as A, Base64Padding as P, DerivationStatus, Operation, run},
    recovery::proposals::{
        TransformAssessment, TransformAssessmentResult as Ar, TransformEvidence as Ev,
        TransformIneligibility as Inel, TransformProposalBudget,
        TransformProposalDisposition as Disp, TransformProposalReport, propose_transforms,
        transform_proposal_scan_work_bound,
    },
};

const STD_REQ: Operation = b64(A::Standard, P::Required);
const STD_FORB: Operation = b64(A::Standard, P::Forbidden);
const URL_REQ: Operation = b64(A::UrlSafe, P::Required);
const URL_FORB: Operation = b64(A::UrlSafe, P::Forbidden);

const fn budget(max_candidates: usize, max_reports: usize) -> TransformProposalBudget {
    TransformProposalBudget {
        max_candidates,
        max_reports,
    }
}

fn alias_of(rep: &Operation) -> Disp {
    Disp::AliasOf {
        representative: rep.clone(),
    }
}

fn proposed_ops(report: &TransformProposalReport) -> Vec<Operation> {
    report
        .proposals
        .iter()
        .filter_map(|p| p.recipe.steps.first().cloned())
        .collect()
}

fn b64_dispositions(report: &TransformProposalReport) -> Vec<(Operation, Disp)> {
    report
        .assessments
        .iter()
        .filter_map(|a| match &a.result {
            Ar::Eligible {
                evidence: Ev::Base64Syntax { .. },
                disposition,
            } => Some((a.operation.clone(), disposition.clone())),
            Ar::Eligible { .. } | Ar::Ineligible { .. } => None,
        })
        .collect()
}

fn assessment<'a>(
    report: &'a TransformProposalReport,
    op: &Operation,
) -> Option<&'a TransformAssessment> {
    report.assessments.iter().find(|item| &item.operation == op)
}

fn assert_b64_class(
    input: &[u8],
    b: TransformProposalBudget,
    rep: &Operation,
    rep_disp: Disp,
    aliases: &[Operation],
    expected_omitted: usize,
) {
    let report = propose_transforms(input, b);
    let expected_ops = if rep_disp == Disp::Proposed {
        vec![rep.clone()]
    } else {
        Vec::new()
    };
    assert_eq!(proposed_ops(&report), expected_ops);
    assert_eq!(report.omissions.candidates, expected_omitted);
    let mut expected = vec![(rep.clone(), rep_disp)];
    expected.extend(aliases.iter().cloned().map(|op| (op, alias_of(rep))));
    let observed = b64_dispositions(&report);
    assert_eq!(observed.len(), expected.len());
    assert_eq!(observed, expected);
}

#[test]
fn proposes_complete_syntax() {
    let report = propose_transforms(b"4142", budget(8, 8));
    assert_eq!(
        proposed_ops(&report),
        vec![Operation::HexDecode {}, STD_REQ]
    );
    assert_eq!(
        (
            report.proposals.len(),
            report.assessments.len(),
            b64_dispositions(&report).len()
        ),
        (2, 7, 4)
    );
    assert!(
        report
            .proposals
            .iter()
            .all(|p| p.recipe.steps.len() == 1 && p.recipe.constraints.is_empty())
    );
}

#[test]
fn rejects_partial_encodings() {
    for input in [b"123".as_slice(), b"4g"] {
        let report = propose_transforms(input, budget(8, 8));
        assert!(
            assessment(&report, &Operation::HexDecode {})
                .is_some_and(|a| matches!(&a.result, Ar::Ineligible { .. }))
        );
    }
}

#[test]
fn rejects_noncanonical_base64() {
    for input in [b"TQ=".as_slice(), b"TR==", b"TR", b"Q"] {
        let report = propose_transforms(input, budget(8, 8));
        assert!(
            report
                .proposals
                .iter()
                .all(|p| !matches!(p.recipe.steps.first(), Some(Operation::Base64Decode { .. })))
        );
    }
}

#[test]
fn proposes_headers_only() {
    let gzip = propose_transforms(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 3], budget(8, 8));
    let zlib = propose_transforms(&[0x78, 0x9c], budget(8, 8));
    assert_eq!(proposed_ops(&gzip), vec![Operation::GzipDecompress {}]);
    assert_eq!(proposed_ops(&zlib), vec![Operation::ZlibDecompress {}]);
    assert!(gzip.assessments.iter().any(|a| matches!(
        &a.result,
        Ar::Eligible {
            evidence: Ev::GzipHeader { .. },
            disposition: Disp::Proposed
        }
    )));
    assert!(zlib.assessments.iter().any(|a| matches!(
        &a.result,
        Ar::Eligible {
            evidence: Ev::ZlibHeader { .. },
            disposition: Disp::Proposed
        }
    )));
}

#[test]
fn rejects_invalid_headers() {
    let invalid: [&[u8]; 4] = [
        &[0x1f, 0x8b, 0x08, 0xe0, 0, 0, 0, 0, 0, 3],
        &[0x78, 0x00],
        &[0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3, b'n'],
        &[0x78, 0x20],
    ];
    for bytes in invalid {
        assert_eq!(proposed_ops(&propose_transforms(bytes, budget(8, 8))), []);
    }
}

#[test]
fn reports_budget_omissions() {
    let report = propose_transforms(b"4142", budget(2, 3));
    assert_eq!(
        (
            report.proposals.len(),
            report.assessments.len(),
            report.omissions.candidates,
            report.omissions.reports
        ),
        (2, 3, 0, 4)
    );
}

#[test]
fn keeps_budgets_independent() {
    let report = propose_transforms(b"4142", budget(1, 0));
    assert_eq!(
        (
            report.proposals.len(),
            report.assessments.len(),
            report.omissions.candidates,
            report.omissions.reports
        ),
        (1, 0, 1, 7)
    );
    assert!(matches!(
        report.proposals.first().map(|p| &p.evidence),
        Some(Ev::HexSyntax { digit_count: 4 })
    ));
}

#[test]
fn rejects_empty_input() {
    let report = propose_transforms(b"", budget(8, 8));
    assert_eq!(
        (
            report.proposals.len(),
            report.assessments.len(),
            report.omissions.candidates
        ),
        (0, 7, 0)
    );
    assert!(report.assessments.iter().all(|a| matches!(
        &a.result,
        Ar::Ineligible {
            reason: Inel::EmptyInput
        }
    )));
}

#[test]
fn reports_padding_variants() {
    assert_eq!(
        proposed_ops(&propose_transforms(b"+/8=", budget(8, 8))),
        vec![STD_REQ]
    );
    assert_eq!(
        proposed_ops(&propose_transforms(b"-_8", budget(8, 8))),
        vec![URL_FORB]
    );
}

#[test]
fn shares_one_candidate_for_unpadded_full_quartets() {
    assert_b64_class(
        b"TWFu",
        budget(8, 8),
        &STD_REQ,
        Disp::Proposed,
        &[STD_FORB, URL_REQ, URL_FORB],
        0,
    );
}

#[test]
fn shares_candidates_for_padded_and_unpadded_partial_inputs() {
    assert_b64_class(
        b"TWE=",
        budget(8, 8),
        &STD_REQ,
        Disp::Proposed,
        &[URL_REQ],
        0,
    );
    assert_b64_class(
        b"TWE",
        budget(8, 8),
        &STD_FORB,
        Disp::Proposed,
        &[URL_FORB],
        0,
    );
}

#[test]
fn keeps_alphabet_specific_modes_distinct_and_rejects_mixed_alphabets() {
    assert_b64_class(
        b"+///",
        budget(8, 8),
        &STD_REQ,
        Disp::Proposed,
        &[STD_FORB],
        0,
    );
    assert_b64_class(b"-_8", budget(8, 8), &URL_FORB, Disp::Proposed, &[], 0);
    let mixed = propose_transforms(b"+_8", budget(8, 8));
    assert_eq!(
        (
            proposed_ops(&mixed).len(),
            b64_dispositions(&mixed).len(),
            mixed.assessments.len()
        ),
        (0, 0, 7)
    );
    let b64_items: Vec<_> = mixed
        .assessments
        .iter()
        .filter(|a| matches!(&a.operation, Operation::Base64Decode { .. }))
        .collect();
    assert_eq!(b64_items.len(), 4);
    assert!(b64_items.iter().all(|a| matches!(
        &a.result,
        Ar::Ineligible {
            reason: Inel::InvalidBase64Syntax
        }
    )));
}

#[test]
fn serialized_report_round_trips_aliases_and_rejection_evidence() -> TestResult {
    let report = propose_transforms(b"+///", budget(8, 7));
    let restored: TransformProposalReport = serde_json::from_slice(&serde_json::to_vec(&report)?)?;
    assert_eq!(restored, report);
    assert!(
        b64_dispositions(&restored)
            .iter()
            .any(|(_, d)| matches!(d, Disp::AliasOf { .. }))
    );
    assert!(restored.assessments.iter().any(|a| matches!(
        &a.result,
        Ar::Ineligible {
            reason: Inel::InvalidBase64Syntax
        }
    )));
    Ok(())
}

#[test]
fn zero_candidate_budget_counts_equivalence_classes_and_retains_assessments() {
    let report = propose_transforms(b"TWFu", budget(0, 7));
    assert_eq!((report.assessments.len(), report.omissions.reports), (7, 0));
    assert_b64_class(
        b"TWFu",
        budget(0, 7),
        &STD_REQ,
        Disp::OmittedByCandidateBudget,
        &[STD_FORB, URL_REQ, URL_FORB],
        1,
    );
}

#[test]
fn matches_base64_decoder_rules() -> TestResult {
    let inputs: &[&[u8]] = &[
        b"TWFu", b"TWE=", b"TWE", b"TQ==", b"TQ=", b"TR==", b"TR", b"Q", b"+/8=", b"-_8", b"+/8",
        b"-_8=", b"+_8", b"AA==\n", b"AAAAA",
    ];
    for input in inputs {
        let report = propose_transforms(input, budget(8, 8));
        for op in [STD_REQ, STD_FORB, URL_REQ, URL_FORB] {
            let canonical = run(input, &recipe(op.clone()))?;
            let expected_ok = canonical.status == DerivationStatus::Completed;
            let item = assessment(&report, &op);
            assert_eq!(
                item.is_some_and(|a| matches!(&a.result, Ar::Eligible { .. })),
                expected_ok
            );
            if expected_ok {
                let decoded = item.and_then(|a| match &a.result {
                    Ar::Eligible {
                        evidence: Ev::Base64Syntax { decoded_bytes, .. },
                        ..
                    } => Some(*decoded_bytes),
                    Ar::Eligible { .. } | Ar::Ineligible { .. } => None,
                });
                assert_eq!(decoded, Some(canonical.output.len()));
            }
        }
    }
    Ok(())
}

#[test]
fn accepts_complete_optional_headers() -> TestResult {
    let mut header = vec![
        0x1f, 0x8b, 0x08, 0x1e, 0, 0, 0, 0, 0, 3, 2, 0, 0xaa, 0xbb, b'n', b'a', b'm', b'e', 0,
        b'c', b'o', b'm', b'm', b'e', b'n', b't', 0,
    ];
    let crc = u16::try_from(crc32fast::hash(&header) & u32::from(u16::MAX))?.to_le_bytes();
    header.extend_from_slice(&crc);
    let report = propose_transforms(&header, budget(8, 8));
    assert_eq!(proposed_ops(&report), vec![Operation::GzipDecompress {}]);
    assert!(report.assessments.iter().any(|a| matches!(
        &a.result,
        Ar::Eligible {
            evidence: Ev::GzipHeader {
                header_crc_checked: true,
                ..
            },
            ..
        }
    )));
    Ok(())
}

#[test]
fn accepts_dictionary_header() {
    let report = propose_transforms(&[0x78, 0x20, 0x00, 0x00, 0x00, 0x01], budget(8, 8));
    assert_eq!(proposed_ops(&report), vec![Operation::ZlibDecompress {}]);
    assert!(report.assessments.iter().any(|a| matches!(
        &a.result,
        Ar::Eligible {
            evidence: Ev::ZlibHeader {
                dictionary_id: Some(1),
                ..
            },
            ..
        }
    )));
}

#[test]
fn exposes_recipe_operations() {
    let report = propose_transforms(b"4142", budget(1, 7));
    assert_eq!(
        report.proposals.first().map(|p| &p.recipe),
        Some(&recipe(Operation::HexDecode {}))
    );
}

#[test]
fn proposal_scan_work_bound_covers_full_input_passes_and_fixed_header_reads() {
    assert_eq!(transform_proposal_scan_work_bound(0), Some(0));
    assert_eq!(transform_proposal_scan_work_bound(1), Some(13));
    assert_eq!(transform_proposal_scan_work_bound(64), Some(7 * 64 + 6));
    assert_eq!(transform_proposal_scan_work_bound(usize::MAX), None);
}

#[test]
fn negative_projection_keeps_omitted_candidates_and_aliases() {
    for input in [
        b"".as_slice(),
        b"x",
        b"\xff\xff",
        b"00",
        b"AAAA",
        b"\x78\x9c",
        b"\x1f\x8b\x08\0\0\0\0\0\0\0",
    ] {
        for limits in [budget(0, 0), budget(1, 1), budget(7, 7)] {
            let expected = propose_transforms(input, limits);
            let report =
                l2_workbench::recovery::proposals::propose_transforms_if_eligible(input, limits);
            let eligible = !expected.proposals.is_empty() || expected.omissions.candidates != 0;
            assert_eq!(report, eligible.then_some(expected));
        }
    }
}
