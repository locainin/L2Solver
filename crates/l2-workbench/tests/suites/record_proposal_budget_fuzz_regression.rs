use crate::support::TestResult;
use l2_workbench::protocol::{
    RecordDiscoveryLimits, RecordLimits, RecordSchemaProposalLimits, propose_record_schema_space,
};

#[derive(Clone, Copy)]
enum BudgetKind {
    Length,
    Pair,
}

#[test]
fn omitted_length_and_pair_checks_can_exceed_the_work_budget() -> TestResult {
    type FuzzCase<'a> = (&'a [u8], &'a [u8], &'a [u8], usize, BudgetKind);
    let cases: [FuzzCase<'_>; 2] = [
        (
            &[0x0a, 0x00, 0x02, 0x0a, 0x0d],
            &[0x0a, 0x01, 0x01, 0x0d],
            &[0x0a, 0x02, 0x00],
            9,
            BudgetKind::Length,
        ),
        (
            &[0x02, 0x00, 0x02, 0x02, 0x00],
            &[0x02, 0x01, 0x02, 0x8e, 0x00],
            &[0x02, 0x02, 0x00],
            10,
            BudgetKind::Pair,
        ),
    ];
    for (first, second, held_out, input_len, kind) in cases {
        let limits = fuzz_proposal_limits(input_len);
        let report = propose_record_schema_space(&[first, second], &[held_out], limits)?;
        let (examined, omitted, budget) = match kind {
            BudgetKind::Length => (
                report.examined_length_checks,
                report.omitted_length_checks,
                limits.max_length_checks,
            ),
            BudgetKind::Pair => (
                report.examined_pair_checks,
                report.omitted_pair_checks,
                limits.max_pair_checks,
            ),
        };
        assert!(examined <= budget);
        assert!(omitted > 0);
        assert!(
            examined + omitted > budget,
            "omitted checks describe the unexamined domain beyond the work budget"
        );
        assert!(!report.search_exhaustive_within_plan);
    }
    Ok(())
}

fn fuzz_proposal_limits(input_length: usize) -> RecordSchemaProposalLimits {
    let input_limit = input_length.saturating_add(16).clamp(16, 272);
    let record_limits = RecordLimits {
        max_input_bytes: input_limit,
        max_records: 8,
        max_identifier_bytes: 4,
        max_report_bytes: 4_096,
        max_groups: 4,
        max_output_bytes: input_limit,
        max_issue_examples: 4,
    };
    RecordSchemaProposalLimits {
        discovery: RecordDiscoveryLimits {
            max_candidates: 8,
            max_messages: 3,
            max_survivors: 4,
            max_falsifications: 4,
            record_limits,
        },
        max_field_offset: 8,
        max_field_checks_per_domain: 32,
        max_pair_checks: 32,
        max_length_checks: 32,
    }
}
