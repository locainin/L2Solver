use std::error::Error;

use l2_canary::{CanaryError, DecodeError, KeyError, RunId, RunIdError};
use l2_core::{DecodeContext, DecodeError as FrameDecodeError};
use l2_segmentation::{
    Agent, AgentId, ControllerEventLedger, DirectedRule, EvaluationError, PlanError, PlanInput,
    PlannedFrameError, ReceiptError, RuleExpectation, SegmentId, plan,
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

    let src_agent = Agent::new(src_id, src_seg, iface(7)?);
    assert_eq!(
        (src_agent.id(), src_agent.segment(), src_agent.interface()),
        (src_id, src_seg, iface(7)?)
    );

    // Reversed input order keeps the collection checks sensitive to sorting
    let input = plan_input(
        [0x11; 16],
        &[9, 7],
        &[(0x3b, 9, 9), (0x2a, 7, 7)],
        &[(7, 9, RuleExpectation::Allow, 2)],
    )?;
    let planned = input.plan()?;
    assert_eq!(planned, plan(&input)?);
    assert_eq!(
        PlanInput::from_run_id(RunId::from_recorded([0x11; 16])?).run_id(),
        &[0x11; 16]
    );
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

const PLAN_ERROR_CASES: &[(PlanError, &[&str])] = &[
    (
        PlanError::AgentLimitExceeded {
            count: 65,
            maximum: 64,
        },
        &["65", "64"],
    ),
    (
        PlanError::SegmentLimitExceeded {
            count: 65,
            maximum: 64,
        },
        &["65", "64"],
    ),
    (
        PlanError::RuleLimitExceeded {
            count: 4_097,
            maximum: 4_096,
        },
        &["4097", "4096"],
    ),
    (
        PlanError::ProbeLimitExceeded {
            count: 5_000,
            maximum: 4_096,
        },
        &["5000", "4096"],
    ),
    (PlanError::ProbeCountOverflow, &["overflow"]),
    (PlanError::SequenceOverflow, &["overflow"]),
    (
        PlanError::AttemptsOutOfRange {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
            attempts: 9,
            minimum: 1,
            maximum: 8,
        },
        &["9", "1..=8"],
    ),
    (
        PlanError::DuplicateSegment {
            segment: SegmentId::new(1),
        },
        &["SegmentId(1)"],
    ),
    (
        PlanError::UnknownSourceSegment {
            segment: SegmentId::new(1),
        },
        &["SegmentId(1)"],
    ),
    (
        PlanError::UnknownDestinationSegment {
            segment: SegmentId::new(2),
        },
        &["SegmentId(2)"],
    ),
    (
        PlanError::DuplicateRule {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
        },
        &["SegmentId(1)->SegmentId(2)"],
    ),
    (
        PlanError::NoSourceAgents {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
        },
        &["source"],
    ),
    (
        PlanError::NoDestinationAgents {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
        },
        &["destination"],
    ),
    (
        PlanError::NoDistinctAgentPairs {
            segment: SegmentId::new(1),
        },
        &["SegmentId(1)"],
    ),
];

#[test]
fn run_identity_and_plan_error_display() -> TestResult {
    assert_ne!(PlanInput::new()?.run_id(), &[0; 16]);
    assert_eq!(PlanInput::for_replay([0x77; 16])?.run_id(), &[0x77; 16]);
    assert_eq!(
        PlanInput::for_replay([0; 16]),
        Err(RunIdError::ReservedZero)
    );

    for &(error, needles) in PLAN_ERROR_CASES {
        let text = error.to_string();
        for needle in needles {
            assert!(text.contains(needle), "missing {needle:?} in {text:?}");
        }
    }
    let agent = AgentId::new([0x11; 16])?;
    assert!(
        PlanError::DuplicateAgent { agent }
            .to_string()
            .contains("agent")
    );
    assert!(
        PlanError::UnknownAgentSegment {
            agent,
            segment: SegmentId::new(1),
        }
        .to_string()
        .contains("SegmentId(1)")
    );
    Ok(())
}

#[test]
fn receipt_error_display_is_nonempty() {
    let receipt_errors = [
        ReceiptError::ZeroRunId,
        ReceiptError::ZeroSequence,
        ReceiptError::ZeroFrameHash,
        ReceiptError::InvalidFrame,
        ReceiptError::FrameLengthOverflow,
        ReceiptError::MissingCommitment,
        ReceiptError::MissingTransmitReceipt,
        ReceiptError::CommitmentMismatch,
        ReceiptError::CommitmentCanaryMismatch,
        ReceiptError::ConflictingCommitment,
        ReceiptError::LateCommitment,
        ReceiptError::ZeroClockDomain,
        ReceiptError::ZeroClockTicks,
        ReceiptError::ZeroControllerEvent,
        ReceiptError::ZeroControllerRun,
        ReceiptError::ControllerRunMismatch,
        ReceiptError::ControllerSequenceMismatch,
        ReceiptError::ControllerEventReuse { ordinal: 42 },
        ReceiptError::ControllerEventLimitExceeded {
            maximum: ControllerEventLedger::MAX_EVENTS,
        },
        ReceiptError::ClockDomainMismatch,
        ReceiptError::InvalidWindow,
        ReceiptError::InvalidControllerOrder,
        ReceiptError::CausalCoverageMissing,
        ReceiptError::InterfaceMismatch,
        ReceiptError::SourceInterfaceMismatch,
        ReceiptError::DestinationInterfaceMismatch,
        ReceiptError::ObservationInterfaceMismatch,
        ReceiptError::ObservationOutsideWindow,
        ReceiptError::ObservationScopeMismatch,
        ReceiptError::UnknownProbe,
        ReceiptError::WrongReceiver,
        ReceiptError::ConflictingReceipt,
    ];
    for error in receipt_errors {
        assert_ne!(error.to_string(), "", "{error:?} had empty display");
    }
    assert!(
        ReceiptError::ControllerEventReuse { ordinal: 42 }
            .to_string()
            .contains("42")
    );
    assert!(
        ReceiptError::ControllerEventLimitExceeded {
            maximum: ControllerEventLedger::MAX_EVENTS,
        }
        .to_string()
        .contains(&ControllerEventLedger::MAX_EVENTS.to_string())
    );
}

#[test]
fn error_source_chains_preserve_causes() {
    let canary_err = PlannedFrameError::Canary(CanaryError::ZeroSequence);
    assert_eq!(
        canary_err.source().map(ToString::to_string).as_deref(),
        Some("canary sequence must be nonzero")
    );

    let key_err = PlannedFrameError::Key(KeyError::RunMismatch);
    assert_eq!(
        key_err.source().map(ToString::to_string).as_deref(),
        Some("canary run is outside the session key scope")
    );

    let frame_err = PlannedFrameError::Frame(FrameDecodeError::Truncated {
        context: DecodeContext::EthernetHeader,
        needed: 14,
        available: 4,
    });
    assert_eq!(
        frame_err.source().map(ToString::to_string).as_deref(),
        Some("truncated Ethernet header: need 14 bytes, have 4")
    );

    for error in [
        PlannedFrameError::WrongEtherType,
        PlannedFrameError::CanaryPayloadMismatch,
        PlannedFrameError::FrameLengthOverflow,
    ] {
        assert_ne!(error.to_string(), "");
        assert!(error.source().is_none());
    }

    let from_decode = EvaluationError::from(DecodeError::InvalidTag);
    assert_eq!(
        from_decode,
        EvaluationError::Verification(DecodeError::InvalidTag)
    );
    assert_eq!(
        from_decode.source().map(ToString::to_string).as_deref(),
        Some("canary authentication tag is invalid")
    );

    let from_receipt = EvaluationError::from(ReceiptError::WrongReceiver);
    assert_eq!(
        from_receipt,
        EvaluationError::Receipt(ReceiptError::WrongReceiver)
    );
    assert_eq!(
        from_receipt.source().map(ToString::to_string).as_deref(),
        Some("observation receipt names the wrong receiver")
    );
}
