use crate::support::TestResult;
use l2_workbench::experiment::{
    ExperimentMode, ExperimentOutcome, ExperimentStatus, MAX_INPUT_BYTES, MAX_MUTATIONS,
    MAX_OUTPUT_BYTES, MAX_TOTAL_BYTES, Mutation, MutationFailure, MutationPlan, run,
};

fn run_plan(
    input: &[u8],
    mutations: Vec<Mutation>,
) -> TestResult<l2_workbench::experiment::ExperimentReport> {
    Ok(run(
        input,
        &MutationPlan { mutations },
        ExperimentMode::Offline,
    )?)
}

#[test]
fn input_plan_and_json_schema_limits_rejected() {
    let empty = MutationPlan {
        mutations: Vec::new(),
    };
    assert!(
        run(
            &vec![0_u8; MAX_INPUT_BYTES + 1],
            &empty,
            ExperimentMode::Offline
        )
        .is_err()
    );

    let too_many = MutationPlan {
        mutations: vec![Mutation::Truncate { length: 0 }; MAX_MUTATIONS + 1],
    };
    assert!(run(b"data", &too_many, ExperimentMode::Offline).is_err());

    let mutation = r#"{"operation":"truncate","length":0}"#;
    let plan_json = format!(
        "{{\"mutations\":[{}]}}",
        vec![mutation; MAX_MUTATIONS + 1].join(",")
    );
    assert!(serde_json::from_str::<MutationPlan>(&plan_json).is_err());
    assert!(serde_json::from_str::<MutationPlan>(r#"{"mutations":[],"extra":true}"#).is_err());
    assert!(
        serde_json::from_str::<Mutation>(r#"{"operation":"truncate","length":1,"extra":true}"#)
            .is_err()
    );
}

#[test]
fn invalid_mutation_steps_preserve_input_and_report_explicit_failures() -> TestResult {
    let report = run_plan(
        b"x",
        vec![
            Mutation::Insert {
                offset: 0,
                bytes_hex: "aa".repeat(MAX_OUTPUT_BYTES + 1),
            },
            Mutation::XorRange {
                offset: 0,
                length: 1,
                key_hex: String::from("zz"),
            },
            Mutation::FlipBit { offset: 0, bit: 8 },
            Mutation::XorRange {
                offset: usize::MAX,
                length: 2,
                key_hex: String::from("01"),
            },
            Mutation::Delete {
                offset: usize::MAX,
                length: 2,
            },
            Mutation::Delete {
                offset: 0,
                length: 0,
            },
            Mutation::Insert {
                offset: 2,
                bytes_hex: String::from("01"),
            },
            Mutation::Truncate { length: 2 },
        ],
    )?;
    let expected_hash = l2_workbench::sha256(b"x");
    let expected_failures = [
        MutationFailure::OutputTooLarge,
        MutationFailure::InvalidHex,
        MutationFailure::InvalidBit,
        MutationFailure::RangeOutOfBounds,
        MutationFailure::RangeOutOfBounds,
        MutationFailure::EmptyRange,
        MutationFailure::RangeOutOfBounds,
        MutationFailure::InvalidTruncateLength,
    ];
    assert_eq!(report.steps.len(), expected_failures.len() + 1);
    for (step, reason) in report.steps.iter().skip(1).zip(expected_failures) {
        assert_eq!(
            step.outcome,
            ExperimentOutcome::Failed { reason },
            "sequence {}",
            step.sequence
        );
        assert_eq!(
            (step.input_sha256.as_str(), step.output_sha256.as_str()),
            (expected_hash.as_str(), expected_hash.as_str())
        );
    }
    assert_eq!(report.final_sha256, expected_hash);
    Ok(())
}

#[test]
fn xor_keys_and_insert_capacity_boundaries() -> TestResult {
    let report = run_plan(
        b"x",
        [
            String::new(),
            "ff".repeat(256),
            "ff".repeat(257),
            String::from("0"),
        ]
        .into_iter()
        .map(|key_hex| Mutation::XorRange {
            offset: 0,
            length: 1,
            key_hex,
        })
        .collect(),
    )?;
    let outcomes: Vec<_> = report.steps.iter().skip(1).map(|s| &s.outcome).collect();
    assert_eq!(
        outcomes,
        vec![
            &ExperimentOutcome::Failed {
                reason: MutationFailure::InvalidKeyLength
            },
            &ExperimentOutcome::Applied,
            &ExperimentOutcome::Failed {
                reason: MutationFailure::InvalidKeyLength
            },
            &ExperimentOutcome::Failed {
                reason: MutationFailure::InvalidHex
            },
        ]
    );
    assert_eq!(report.final_sha256, l2_workbench::sha256(&[b'x' ^ 0xff]));

    // Insert reaching exact capacity succeeds; 1 byte over fails
    let max_hex = "aa".repeat(MAX_OUTPUT_BYTES);
    let accepted = run_plan(
        b"",
        vec![Mutation::Insert {
            offset: 0,
            bytes_hex: max_hex.clone(),
        }],
    )?;
    assert_eq!(
        accepted.steps.get(1).map(|s| (s.output_length, s.outcome)),
        Some((MAX_OUTPUT_BYTES, ExperimentOutcome::Applied))
    );

    let rejected = run_plan(
        b"x",
        vec![Mutation::Insert {
            offset: 0,
            bytes_hex: max_hex,
        }],
    )?;
    assert_eq!(
        rejected.steps.get(1).map(|s| s.outcome),
        Some(ExperimentOutcome::Failed {
            reason: MutationFailure::OutputTooLarge
        })
    );
    assert_eq!(rejected.final_sha256, l2_workbench::sha256(b"x"));
    Ok(())
}

#[test]
fn cumulative_and_parser_budgets_mark_experiment_partial() -> TestResult {
    let input = vec![b'a'; MAX_INPUT_BYTES];
    let report = run_plan(
        &input,
        vec![Mutation::FlipBit { offset: 0, bit: 0 }; MAX_TOTAL_BYTES / MAX_INPUT_BYTES],
    )?;
    let last = report.steps.last().ok_or("last experiment step missing")?;
    assert_eq!(
        last.outcome,
        ExperimentOutcome::Failed {
            reason: MutationFailure::TotalBytesExceeded
        }
    );
    assert!(report.inspected_bytes <= MAX_TOTAL_BYTES);
    assert_eq!(report.status, ExperimentStatus::Partial);

    let ftp_input = b"NOOP\r\n".repeat(l2_workbench::application::MAX_ENTRIES + 1);
    let report = run_plan(&ftp_input, Vec::new())?;
    let parser = report
        .steps
        .first()
        .and_then(|s| s.parser.as_ref())
        .ok_or("baseline parser summary missing")?;
    assert!(parser.ftp.budget_omissions > 0);
    assert_eq!(report.status, ExperimentStatus::Partial);
    Ok(())
}
