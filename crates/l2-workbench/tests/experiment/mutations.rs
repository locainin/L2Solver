use crate::support::TestResult;
use l2_workbench::{
    application::ParseStatus,
    experiment::{
        ExperimentMode, ExperimentOutcome, ExperimentStatus, Mutation, MutationPlan, run,
    },
    sha256,
};

#[test]
fn explicit_mutations_chain_and_recover_after_invalid_step() -> TestResult {
    let report = run(
        b"abc",
        &MutationPlan {
            mutations: vec![
                Mutation::FlipBit { offset: 0, bit: 0 },
                Mutation::XorRange {
                    offset: 1,
                    length: 1,
                    key_hex: String::from("02"),
                },
                Mutation::Insert {
                    offset: 2,
                    bytes_hex: String::from("21"),
                },
                Mutation::Delete {
                    offset: 1,
                    length: 1,
                },
                Mutation::Truncate { length: 2 },
            ],
        },
        ExperimentMode::Offline,
    )?;
    assert_eq!(
        (
            report.steps.len(),
            report.input_sha256.as_str(),
            report.final_sha256.as_str(),
            report.inspected_bytes
        ),
        (
            6,
            sha256(b"abc").as_str(),
            sha256(b"`!").as_str(),
            3 + 3 + 3 + 4 + 3 + 2
        )
    );
    assert_eq!(
        report.steps.first().map(|s| s.outcome),
        Some(ExperimentOutcome::Baseline)
    );
    assert_eq!(
        report.steps.get(1).map(|s| s.outcome),
        Some(ExperimentOutcome::Applied)
    );
    assert_eq!(
        report.steps.get(3).map(|s| s.output_sha256.as_str()),
        Some(sha256(b"``!c").as_str())
    );
    assert_eq!(report.steps.last().map(|s| s.output_length), Some(2));
    assert!(report.steps.iter().all(|s| s.transport.is_none()));

    // Invalid step leaves bytes intact for subsequent operations
    let recovered = run(
        b"a",
        &MutationPlan {
            mutations: vec![
                Mutation::FlipBit { offset: 3, bit: 0 },
                Mutation::FlipBit { offset: 0, bit: 0 },
            ],
        },
        ExperimentMode::Offline,
    )?;
    assert!(matches!(
        recovered.steps.get(1).map(|s| s.outcome),
        Some(ExperimentOutcome::Failed { .. })
    ));
    assert_eq!(
        recovered.steps.get(1).map(|s| s.input_sha256.as_str()),
        Some(sha256(b"a").as_str())
    );
    assert_eq!(recovered.final_sha256, sha256(b"`"));
    assert_eq!(
        recovered.steps.get(2).map(|s| s.outcome),
        Some(ExperimentOutcome::Applied)
    );
    Ok(())
}

#[test]
fn xor_range_hex_case_and_baseline_parser_summaries() -> TestResult {
    let xor_rep = run(
        b"abcdef",
        &MutationPlan {
            mutations: vec![Mutation::XorRange {
                offset: 1,
                length: 4,
                key_hex: String::from("0102"),
            }],
        },
        ExperimentMode::Offline,
    )?;
    let expected = sha256(b"acaegf");
    let step = xor_rep.steps.get(1).ok_or("XOR step missing")?;
    assert_eq!(
        (
            xor_rep.final_sha256.as_str(),
            step.output_length,
            step.output_sha256.as_str()
        ),
        (expected.as_str(), 6, expected.as_str())
    );

    let hex_rep = run(
        b"x",
        &MutationPlan {
            mutations: vec![Mutation::Insert {
                offset: 1,
                bytes_hex: String::from("4A6b"),
            }],
        },
        ExperimentMode::Offline,
    )?;
    assert_eq!(hex_rep.final_sha256, sha256(b"xJk"));

    let base_rep = run(
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
        &MutationPlan {
            mutations: Vec::new(),
        },
        ExperimentMode::Offline,
    )?;
    let parser = base_rep
        .steps
        .first()
        .and_then(|s| s.parser.as_ref())
        .ok_or("baseline parser summary missing")?;
    assert_eq!(
        (parser.http.finding_count, parser.http.status),
        (1, ParseStatus::Ambiguous)
    );
    assert!(parser.ftp.finding_count <= 256);
    assert_eq!(base_rep.status, ExperimentStatus::Complete);
    assert!(
        base_rep
            .steps
            .first()
            .is_some_and(|s| s.transport.is_none())
    );
    Ok(())
}
