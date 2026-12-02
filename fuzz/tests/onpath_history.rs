#[path = "../fuzz_targets/onpath.rs"]
pub mod onpath;

#[test]
fn lifecycle_smoke() {
    let cases: [&[u8]; 4] = [b"", &[3, 4, 5, 6, 0, 1, 2], &[0xff; 128], &[0; 128]];
    for input in cases {
        let _ = onpath::exercise(input);
    }
}

#[test]
fn exploratory_cleanup() {
    let history = [0, 1, 8, 16, 30, 31, 32, 34, 41];
    assert_eq!(
        onpath::exercise(&history),
        l2_onpath::AssessmentPhase::CleanupRecorded
    );
}

#[test]
fn canary_wire_valid_and_corrupted() {
    assert!(onpath::exercise_with_outcome(b"").1);
    assert!(!onpath::exercise_with_outcome(&[1]).1);
    let mut tag_mutation = vec![0; l2_canary::HEADER_LEN + 1];
    *tag_mutation.last_mut().expect("mutation must not be empty") = 1;
    assert!(!onpath::exercise_with_outcome(&tag_mutation).1);
}

#[test]
fn precheck_capture_loss_rejected() {
    for (byte, expected_loss, expected_complete) in [(14, 0, false), (77, 77, true)] {
        let (receipt, outcome, phase) = onpath::precheck_outcome(b"", byte);

        assert_eq!(receipt.endpoint_count(), 2);
        assert_eq!(receipt.capture_loss(), expected_loss);
        assert_eq!(receipt.is_complete(), expected_complete);
        assert!(matches!(
            outcome,
            Err(l2_onpath::SessionError::PrecheckIncomplete)
        ));
        assert_eq!(phase, l2_onpath::AssessmentPhase::Created);
    }
}

#[test]
fn clean_precheck_accepted() {
    let (receipt, outcome, phase) = onpath::precheck_outcome(b"", 70);

    assert!(receipt.is_complete());
    assert_eq!(receipt.capture_loss(), 0);
    assert!(outcome.is_ok());
    assert_eq!(phase, l2_onpath::AssessmentPhase::Precheck);
    assert_eq!(
        onpath::exercise(&[70]),
        l2_onpath::AssessmentPhase::Precheck
    );
}

#[test]
fn rejected_operation_keeps_state() {
    assert_eq!(
        onpath::exercise(&[0, 1, 8, 2, 30]),
        l2_onpath::AssessmentPhase::OriginalBindingRecorded
    );
}
