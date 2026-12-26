use super::helpers::{
    budgeted_plan, discover_one, encode_7bit_msb, first_discovery, mapping, plan, sample,
    session_plan, single_plan,
};
use crate::carrier::{TestResult, at};
use l2_workbench::{
    carrier::{
        Ambiguity,
        discovery::{DiscoveryError, DiscoveryLimit, DiscoveryMapping, discover},
    },
    derivation::BitRemainder,
    evidence::SourceRange,
};

#[test]
fn discovery_enumerates_parameters_separate_controls() -> TestResult {
    let [first, second, third] = [[0x80, 0x41], [0x01, 0x42], [0x03, 0x43]];
    let samples = [
        sample(1, 20, 2, &first, vec![mapping(0, 0, 2)]),
        sample(2, 20, 1, &second, vec![mapping(0, 2, 2)]),
        sample(3, 21, 3, &third, vec![mapping(0, 4, 2)]),
    ];
    let report = discover(&samples, &plan())?;
    let work_sum: usize = report.candidates.iter().map(|c| c.work_bytes).sum();
    assert_eq!(
        (
            report.parameter_space_size,
            report.attempted_parameters,
            report.candidates.len()
        ),
        (24, 24, 24)
    );
    assert_eq!(report.work_bytes, work_sum);
    assert!(report.work_bytes <= report.work_budget_bytes);
    assert!(report.candidates.iter().all(|c| {
        c.discovery.as_ref().is_some_and(|s| s.unit_count > 0)
            && c.control.as_ref().is_some_and(|s| s.unit_count > 0)
    }));
    assert!(report.candidates.iter().any(|c| c.competitor_count > 1));
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.contains("do not establish"))
    );
    assert_eq!(report.sample_receipts.len(), 3);
    assert!(report.sample_receipts.iter().all(|r| r.mappings.len() == 1));
    Ok(())
}

#[test]
fn discovery_validation_and_budget_errors() {
    let input = [0x80, 0x41, 0x01, 0x42];
    let mut item = sample(1, 1, 1, &input, vec![mapping(0, 0, 2), mapping(3, 2, 1)]);
    assert!(matches!(
        discover_one(&item, &plan()),
        Err(DiscoveryError::InvalidMapping { sample_id: 1 })
    ));

    item.mappings = vec![mapping(0, 0, 4)];
    item.ambiguity = Ambiguity::MultipleCandidates;
    assert!(matches!(
        discover_one(&item, &plan()),
        Err(DiscoveryError::AmbiguousSample { sample_id: 1 })
    ));

    item.ambiguity = Ambiguity::None;
    let mut other = item.clone();
    other.id = 2;
    other.session_id = 2;
    other.direction = "192.0.2.30:40000 -> 192.0.2.20:443".to_owned();
    assert!(matches!(
        discover(&[item, other], &plan()),
        Err(DiscoveryError::MixedIdentity)
    ));

    let bytes = [0x10_u8; 8];
    let ok_sample = sample(1, 1, 1, &bytes, vec![mapping(0, 0, 8)]);
    for widths in [vec![0], vec![1, 1]] {
        let mut invalid = plan();
        invalid.widths = widths;
        assert!(matches!(
            discover_one(&ok_sample, &invalid),
            Err(DiscoveryError::InvalidPlan(_))
        ));
    }

    let mut small_input = plan();
    small_input.max_input_bytes = 7;
    assert!(matches!(
        discover_one(&ok_sample, &small_input),
        Err(DiscoveryError::InputBudgetExceeded {
            observed: 8,
            limit: 7
        })
    ));

    let one_byte = [0x41];
    let tiny_sample = sample(1, 1, 1, &one_byte, vec![mapping(0, 0, 1)]);
    let mut tiny_report = plan();
    tiny_report.max_candidates = 1;
    tiny_report.max_report_bytes = 1;
    assert!(matches!(
        discover_one(&tiny_sample, &tiny_report),
        Err(DiscoveryError::ReportBudgetExceeded { limit: 1 })
    ));
}

#[test]
fn discovery_explicit_input_sample_and_mapping_budgets() -> TestResult {
    let (first, second) = (vec![0x10; 40_000], vec![0x20; 40_000]);
    let samples = [
        sample(1, 1, 1, &first, vec![mapping(0, 0, 40_000)]),
        sample(2, 2, 2, &second, vec![mapping(0, 40_000, 40_000)]),
    ];
    let report = discover(&samples, &budgeted_plan(1, 0, 80_000, 1_000_000, 1024))?;
    assert_eq!(
        (
            report.input_bytes,
            report.input_budget_bytes,
            report.attempted_parameters
        ),
        (80_000, 80_000, 1)
    );
    assert_eq!(
        (report.work_budget_bytes, report.enumeration_complete),
        (1_000_000, true)
    );

    // High sample count governed by explicit budgets
    let byte = [0x41];
    let many: Vec<_> = (1..=4097)
        .map(|id| sample(id, 1, id, &byte, vec![mapping(0, id - 1, 1)]))
        .collect();
    let many_report = discover(&many, &budgeted_plan(8, 0, 4097, 20_000, 2 * 1024 * 1024))?;
    assert_eq!(
        (
            many_report.input_bytes,
            many_report.sample_receipts.len(),
            many_report.attempted_transforms
        ),
        (4097, 4097, 4097)
    );

    // High per-sample mapping count governed by input and report budgets
    let len = 131_080_usize;
    let bytes = vec![0x41; len];
    let maps = (0..len)
        .map(|off| u64::try_from(off).map(|src| mapping(off, src, 1)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut map_plan = budgeted_plan(8, 0, len, len * 3, 64 * 1024 * 1024);
    map_plan.minimum_printable_run_bytes = usize::MAX;
    let map_report = discover_one(&sample(1, 1, 1, &bytes, maps), &map_plan)?;
    assert_eq!(
        (
            map_report.input_bytes,
            at(&map_report.sample_receipts, 0)?.mappings.len()
        ),
        (len, len)
    );
    assert_eq!(first_discovery(&map_report)?.output_length, len / 8);
    Ok(())
}

#[test]
fn discovery_printable_receipts_and_exact_budget() -> TestResult {
    let mut prefixed = vec![0x80, 0xff];
    prefixed.extend(encode_7bit_msb(b"Q5x!"));
    let mut offset_plan = single_plan(7, 7);
    offset_plan.start_offsets = vec![2];
    let prefixed_map = vec![mapping(0, 100, u64::try_from(prefixed.len())?)];
    let report = discover_one(&sample(1, 1, 1, &prefixed, prefixed_map), &offset_plan)?;
    let candidate = at(&report.candidates, 0)?;
    let run = at(&first_discovery(&report)?.printable_runs, 0)?;
    assert_eq!(
        (run.text.as_str(), run.candidate_id, run.output_offset),
        ("Q5x!", 0, 0)
    );
    assert_eq!(run.source_bit_mappings.len(), 1);
    let bit_map = at(&run.source_bit_mappings, 0)?;
    assert_eq!(
        (
            bit_map.source.offset,
            bit_map.source.length,
            bit_map.source_bit_offset,
            bit_map.output_bit_start,
            bit_map.bit_count,
            candidate.bit_mapping.start_bit,
        ),
        (102, 28, 7, 0, 28, 16)
    );

    // Escaped JSON text and u64::MAX identifiers account for exact report byte budgets
    let text = b"A\"\\BC";
    let escaped = encode_7bit_msb(text);
    let escaped_len = u64::try_from(escaped.len())?;
    let max_map = DiscoveryMapping {
        offset: 0,
        range: SourceRange {
            source: format!("sha256:{}", "f".repeat(64)),
            packet: Some(u64::MAX),
            offset: u64::MAX - escaped_len,
            length: escaped_len,
        },
    };
    let max_sample = sample(u64::MAX, u64::MAX, u64::MAX, &escaped, vec![max_map]);
    let mut budget_plan = budgeted_plan(7, 7, 1024, 4096, 16_384);
    budget_plan.minimum_printable_run_bytes = text.len();
    let complete = discover_one(&max_sample, &budget_plan)?;
    let run = at(&first_discovery(&complete)?.printable_runs, 0)?;
    assert_eq!(run.text, "A\"\\BC");
    let exact_budget = serde_json::to_vec(&complete.sample_receipts)?.len()
        + serde_json::to_vec(&complete.omitted_empty_sample_ids)?.len()
        + serde_json::to_vec(run)?.len();
    assert_eq!(complete.report_bytes, exact_budget);

    budget_plan.max_report_bytes = exact_budget - 1;
    let limited = discover_one(&max_sample, &budget_plan)?;
    let summary = first_discovery(&limited)?;
    assert_eq!(
        (summary.printable_runs.len(), summary.printable_runs_omitted),
        (0, 1)
    );
    assert!(!limited.printable_runs_complete);
    Ok(())
}

#[test]
fn discovery_candidate_printable_limits_and_streaming() -> TestResult {
    let bytes = encode_7bit_msb(b"ABCD");
    let one = sample(1, 1, 1, &bytes, vec![mapping(0, 0, 28)]);
    let mut cand_plan = single_plan(1, 0);
    cand_plan.widths = vec![1, 2];
    let cand_report = discover_one(&one, &cand_plan)?;
    assert_eq!(
        (
            cand_report.parameter_space_size,
            cand_report.attempted_parameters,
            cand_report.enumeration_complete
        ),
        (2, 1, false)
    );
    assert!(cand_report.limits.contains(&DiscoveryLimit::CandidateCount));

    let mut run_plan = budgeted_plan(7, 7, 1024, 4096, 700);
    run_plan.minimum_printable_run_bytes = 1;
    let run_report = discover_one(&one, &run_plan)?;
    assert_eq!(
        (
            run_report.attempted_printable_runs,
            run_report.printable_runs_complete
        ),
        (1, false)
    );
    assert!(
        run_report
            .limits
            .contains(&DiscoveryLimit::PrintableRunReportBytes)
    );
    let summary = first_discovery(&run_report)?;
    assert_eq!(
        (summary.printable_runs.len(), summary.printable_runs_omitted),
        (0, 1)
    );

    // Multi-sample PerSession streaming stays within explicit work budget
    let part = vec![0xff; 600_000];
    let stream_samples = [
        sample(1, 1, 1, &part, vec![mapping(0, 0, 600_000)]),
        sample(2, 1, 2, &part, vec![mapping(0, 600_000, 600_000)]),
        sample(3, 1, 3, &part, vec![mapping(0, 1_200_000, 600_000)]),
        sample(4, 1, 4, &part, vec![mapping(0, 1_800_000, 600_000)]),
    ];
    let mut stream_plan = session_plan(7, 2_400_000, 4_000_000, 4096);
    stream_plan.remainder = BitRemainder::ZeroFill;
    let stream_report = discover(&stream_samples, &stream_plan)?;
    assert_eq!(stream_report.input_bytes, 2_400_000);
    let discovery = first_discovery(&stream_report)?;
    let control = at(&stream_report.candidates, 0)?
        .control
        .as_ref()
        .ok_or("missing control summary")?;
    assert_eq!(
        (
            discovery.unit_count,
            discovery.failed_units,
            discovery.lengths.output_minimum
        ),
        (1, 0, Some(171_429))
    );
    assert_eq!((control.unit_count, control.failed_units), (1, 0));
    Ok(())
}
