use l2_canary::{DecodeError, RunIdError};
use l2_segmentation::{
    AgentId, DirectedRule, EvaluationError, PlanError, PlanInput, RuleExpectation, SegmentId, plan,
};

use super::support::{TestResult, iface, key_for, plan_input, probe_at};

#[test]
fn model_types_and_plan_accessors_preserve_values() -> TestResult {
    let src_id = AgentId::new([0x2a; 16])?;
    assert_eq!(src_id.bytes(), [0x2a; 16]);
    assert_eq!(src_id.as_bytes(), &[0x2a; 16]);
    assert_eq!(<[u8; 16]>::from(src_id), [0x2a; 16]);
    assert_eq!((SegmentId::new(7).get(), SegmentId::from(9).get()), (7, 9));

    let (src_seg, dst_seg) = (SegmentId::new(7), SegmentId::new(9));
    let rule = DirectedRule::new(src_seg, dst_seg, RuleExpectation::Allow, 2);
    assert_eq!(
        (
            rule.source(),
            rule.destination(),
            rule.expectation(),
            rule.attempts()
        ),
        (src_seg, dst_seg, RuleExpectation::Allow, 2)
    );

    // Reversed input order keeps the collection checks sensitive to sorting
    let planned = plan(&plan_input(
        [0x11; 16],
        &[9, 7],
        &[(0x3b, 9, 9), (0x2a, 7, 7)],
        &[(7, 9, RuleExpectation::Allow, 2)],
    )?)?;
    assert_eq!(planned.run_id(), &[0x11; 16]);
    assert_eq!(planned.segments(), &[src_seg, dst_seg]);
    assert_eq!(planned.agents().len(), 2);
    assert_eq!(planned.rules(), &[rule]);
    assert_eq!(planned.probes().len(), 2);

    let mut expected_nonce = [0_u8; 16];
    expected_nonce[..8].copy_from_slice(&2_u64.to_be_bytes());
    expected_nonce[8..].copy_from_slice(b"l2seg-v1");
    let probe = probe_at(&planned, 1)?;
    assert_eq!(
        (probe.source_segment(), probe.destination_segment()),
        (src_seg, dst_seg)
    );
    assert_eq!(
        (probe.source_agent_id(), probe.destination_agent_id()),
        (src_id, AgentId::new([0x3b; 16])?)
    );
    assert_eq!(
        (probe.source_interface(), probe.destination_interface()),
        (iface(7)?, iface(9)?)
    );
    assert_eq!(
        (
            probe.expectation(),
            probe.attempt(),
            probe.sequence(),
            probe.nonce()
        ),
        (RuleExpectation::Allow, 2, 2, expected_nonce)
    );

    let canary = probe.canary()?;
    assert_eq!(
        (
            canary.run_id().into_bytes(),
            canary.source_agent_id().bytes(),
            canary.destination_agent_id().bytes(),
            canary.sequence(),
            canary.nonce()
        ),
        ([0x11; 16], [0x2a; 16], [0x3b; 16], 2, expected_nonce)
    );
    assert!(l2_canary::encode(&canary, &key_for(&canary)?).is_ok());
    Ok(())
}

#[test]
fn run_identity_and_diagnostic_error_text() -> TestResult {
    assert_ne!(PlanInput::new()?.run_id(), &[0; 16]);
    assert_eq!(PlanInput::for_replay([0x77; 16])?.run_id(), &[0x77; 16]);
    assert_eq!(
        PlanInput::for_replay([0; 16]),
        Err(RunIdError::ReservedZero)
    );

    for (actual, expected) in [
        (
            PlanError::ProbeCountOverflow.to_string(),
            "planned probe count overflowed",
        ),
        (
            PlanError::SequenceOverflow.to_string(),
            "probe sequence material overflowed",
        ),
        (
            PlanError::NoDistinctAgentPairs {
                segment: SegmentId::new(7),
            }
            .to_string(),
            "same-segment rule SegmentId(7)->SegmentId(7) needs at least two distinct agents",
        ),
        (
            EvaluationError::Verification(DecodeError::InvalidTag).to_string(),
            "canary observation verification failed: canary authentication tag is invalid",
        ),
    ] {
        assert_eq!(actual, expected);
    }
    Ok(())
}
