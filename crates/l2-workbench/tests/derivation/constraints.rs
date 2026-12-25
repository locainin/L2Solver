use super::support::{
    TestResult, ZERO_AES_GCM_CT_TAG, constrained, constraint_status, run_constraint, step_status,
};
use l2_workbench::{
    derivation::{
        ChecksumByteOrder, Constraint, ConstraintFailure, ConstraintStatus, DerivationStatus,
        MAX_INPUT_BYTES, Operation, StepStatus, run,
    },
    hypothesis::{self, CandidateStatus, Family, SearchPlan},
};

fn zero_aes_gcm_constraint() -> Constraint {
    Constraint::AesGcm {
        key: vec![0; 16].into(),
        nonce: vec![0; 12].into(),
        associated_data: Vec::new().into(),
    }
}

#[test]
fn explicit_constraints_predicates_and_json() -> TestResult {
    let rec = constrained(
        vec![Operation::HexDecode {}],
        vec![
            Constraint::Length { bytes: 4 },
            Constraint::Prefix {
                bytes: b"pass".to_vec(),
            },
            Constraint::Sha256 {
                expected_hex: "0".repeat(64),
            },
            Constraint::Utf8 {},
            Constraint::Json {},
        ],
    );
    let report = run(b"70617373", &rec)?;
    assert_eq!(report.status, DerivationStatus::Completed);
    let satisfied: Vec<bool> = report
        .constraints
        .iter()
        .map(|item| matches!(item.status, ConstraintStatus::Satisfied))
        .collect();
    assert_eq!(satisfied, [true, true, false, true, false]);
    assert!(matches!(
        constraint_status(&report, 2),
        Some(ConstraintStatus::Violated { .. })
    ));
    assert!(matches!(
        constraint_status(&report, 4),
        Some(ConstraintStatus::Violated { .. })
    ));

    let json_report = run(
        b"7b226f6b223a747275657d",
        &constrained(vec![Operation::HexDecode {}], vec![Constraint::Json {}]),
    )?;
    assert!(matches!(
        constraint_status(&json_report, 0),
        Some(ConstraintStatus::Satisfied)
    ));

    let mismatched = run(
        b"bytes",
        &constrained(
            Vec::new(),
            vec![
                Constraint::Length { bytes: 3 },
                Constraint::Prefix {
                    bytes: b"other".to_vec(),
                },
            ],
        ),
    )?;
    assert_eq!(mismatched.constraints.len(), 2);
    assert!(
        mismatched
            .constraints
            .iter()
            .all(|item| matches!(item.status, ConstraintStatus::Violated { .. }))
    );
    Ok(())
}

#[test]
fn failed_transform_constraints_not_evaluated() -> TestResult {
    let rec = constrained(
        vec![
            Operation::Slice {
                start: 0,
                length: Some(3),
            },
            Operation::HexDecode {},
            Operation::Reverse {},
        ],
        vec![Constraint::Length { bytes: 2 }],
    );
    let report = run(b"abcde", &rec)?;
    assert_eq!(report.status, DerivationStatus::Failed { step_index: 1 });
    assert_eq!(report.output, b"abc");
    assert!(matches!(step_status(&report, 0), Some(StepStatus::Applied)));
    assert!(matches!(
        step_status(&report, 2),
        Some(StepStatus::Skipped { after_step: 1 })
    ));
    assert!(matches!(
        constraint_status(&report, 0),
        Some(ConstraintStatus::NotEvaluated { after_step: 1 })
    ));
    Ok(())
}

#[test]
fn prefix_limit_and_sha256_expectations() -> TestResult {
    let boundary = vec![b'a'; MAX_INPUT_BYTES];
    let accepted = run_constraint(
        &boundary,
        Constraint::Prefix {
            bytes: boundary.clone(),
        },
    )?;
    assert!(matches!(
        constraint_status(&accepted, 0),
        Some(ConstraintStatus::Satisfied)
    ));

    let rejected = run_constraint(
        b"a",
        Constraint::Prefix {
            bytes: vec![b'a'; MAX_INPUT_BYTES + 1],
        },
    )?;
    assert!(matches!(
        constraint_status(&rejected, 0),
        Some(ConstraintStatus::Invalid {
            reason: ConstraintFailure::PrefixTooLong { .. }
        })
    ));

    let sha_constraints = vec![
        Constraint::Sha256 {
            expected_hex: "0".repeat(63),
        },
        Constraint::Sha256 {
            expected_hex: "g".repeat(64),
        },
    ];
    let sha_report = run(b"bytes", &constrained(Vec::new(), sha_constraints.clone()))?;
    assert_eq!(sha_report.constraints.len(), 2);
    for (result, expected) in sha_report.constraints.iter().zip(&sha_constraints) {
        assert_eq!(&result.constraint, expected);
        assert!(matches!(
            result.status,
            ConstraintStatus::Invalid {
                reason: ConstraintFailure::InvalidSha256Expectation
            }
        ));
    }
    Ok(())
}

#[test]
fn crc32_constraint_disjoint_range_field() -> TestResult {
    let mut bytes = b"123456789\xcb\xf4\x39\x26".to_vec();
    let constraint = Constraint::Crc32 {
        data_offset: 0,
        data_length: 9,
        checksum_offset: 9,
        byte_order: ChecksumByteOrder::BigEndian,
    };
    let valid = run_constraint(&bytes, constraint.clone())?;
    assert!(matches!(
        constraint_status(&valid, 0),
        Some(ConstraintStatus::Satisfied)
    ));

    if let Some(first_byte) = bytes.first_mut() {
        *first_byte = b'X';
    }
    let mismatch = run_constraint(&bytes, constraint)?;
    assert!(matches!(
        constraint_status(&mismatch, 0),
        Some(ConstraintStatus::Violated {
            reason: ConstraintFailure::ChecksumMismatch {
                expected: 0xcbf4_3926,
                actual,
            }
        }) if *actual != 0xcbf4_3926
    ));

    let overlapping = run_constraint(
        b"abcd",
        Constraint::Crc32 {
            data_offset: 0,
            data_length: 4,
            checksum_offset: 2,
            byte_order: ChecksumByteOrder::BigEndian,
        },
    )?;
    assert!(matches!(
        constraint_status(&overlapping, 0),
        Some(ConstraintStatus::Invalid {
            reason: ConstraintFailure::InvalidChecksumParameters
        })
    ));
    Ok(())
}

#[test]
fn aes_gcm_constraint_and_search_qualification() -> TestResult {
    let constraint = zero_aes_gcm_constraint();
    let mut invalid_tag = ZERO_AES_GCM_CT_TAG;
    if let Some(tag_byte) = invalid_tag.last_mut() {
        *tag_byte ^= 1;
    }

    let valid = run_constraint(&ZERO_AES_GCM_CT_TAG, constraint.clone())?;
    assert!(matches!(
        constraint_status(&valid, 0),
        Some(ConstraintStatus::Satisfied)
    ));
    let rejected = run_constraint(&invalid_tag, constraint.clone())?;
    assert!(matches!(
        constraint_status(&rejected, 0),
        Some(ConstraintStatus::Violated {
            reason: ConstraintFailure::AuthenticatedDecryptionFailed
        })
    ));
    let invalid_params = run_constraint(
        &ZERO_AES_GCM_CT_TAG,
        Constraint::AesGcm {
            key: vec![0; 24].into(),
            nonce: vec![0; 12].into(),
            associated_data: Vec::new().into(),
        },
    )?;
    assert!(matches!(
        constraint_status(&invalid_params, 0),
        Some(ConstraintStatus::Invalid {
            reason: ConstraintFailure::InvalidAesGcmParameters
        })
    ));

    for (input, expected) in [
        (&ZERO_AES_GCM_CT_TAG, CandidateStatus::ConstraintsSatisfied),
        (&invalid_tag, CandidateStatus::ConstraintFailed),
    ] {
        let plan = SearchPlan {
            families: vec![Family::Reverse],
            constraints: vec![constraint.clone()],
            max_depth: 1,
            max_candidates: 2,
        };
        let search = hypothesis::search(input, &plan)?;
        assert_eq!(search.candidates.first().map(|c| c.status), Some(expected));
        assert!(
            search
                .limitations
                .iter()
                .any(|lim| lim.contains("supplied key, nonce, and associated data"))
        );
    }
    Ok(())
}
