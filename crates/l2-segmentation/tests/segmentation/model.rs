use std::error::Error;

use l2_canary::{CanaryError, DecodeError, KeyError, RunId, RunIdError};
use l2_core::{DecodeContext, DecodeError as FrameDecodeError};
use l2_segmentation::{
    Agent, AgentId, DirectedRule, EvaluationError, PlanError, PlanInput, PlannedFrameError,
    ReceiptError, RuleExpectation, SegmentId, plan,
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

const PLAN_ERROR_CASES: &[(PlanError, &str)] = &[
    (
        PlanError::AgentLimitExceeded {
            count: 65,
            maximum: 64,
        },
        "agent count 65 exceeds maximum 64",
    ),
    (
        PlanError::SegmentLimitExceeded {
            count: 65,
            maximum: 64,
        },
        "segment count 65 exceeds maximum 64",
    ),
    (
        PlanError::RuleLimitExceeded {
            count: 4_097,
            maximum: 4_096,
        },
        "directed rule count 4097 exceeds maximum 4096",
    ),
    (
        PlanError::ProbeLimitExceeded {
            count: 5_000,
            maximum: 4_096,
        },
        "planned probe count 5000 exceeds maximum 4096",
    ),
    (
        PlanError::AttemptsOutOfRange {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
            attempts: 9,
            minimum: 1,
            maximum: 8,
        },
        "rule SegmentId(1)->SegmentId(2) has 9 attempts; range is 1..=8",
    ),
    (
        PlanError::DuplicateSegment {
            segment: SegmentId::new(1),
        },
        "segment SegmentId(1) is declared more than once",
    ),
    (
        PlanError::UnknownSourceSegment {
            segment: SegmentId::new(1),
        },
        "rule source segment SegmentId(1) is unknown",
    ),
    (
        PlanError::UnknownDestinationSegment {
            segment: SegmentId::new(2),
        },
        "rule destination segment SegmentId(2) is unknown",
    ),
    (
        PlanError::DuplicateRule {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
        },
        "rule SegmentId(1)->SegmentId(2) is declared more than once",
    ),
    (
        PlanError::NoSourceAgents {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
        },
        "rule SegmentId(1)->SegmentId(2) has no source agents",
    ),
    (
        PlanError::NoDestinationAgents {
            source: SegmentId::new(1),
            destination: SegmentId::new(2),
        },
        "rule SegmentId(1)->SegmentId(2) has no destination agents",
    ),
];

const RECEIPT_ERROR_CASES: &[(ReceiptError, &str)] = &[
    (
        ReceiptError::ZeroRunId,
        "receipt run ID must not be all zeroes",
    ),
    (
        ReceiptError::ZeroSequence,
        "receipt probe sequence must be nonzero",
    ),
    (
        ReceiptError::ZeroFrameHash,
        "transmit frame hash must be nonzero",
    ),
    (
        ReceiptError::InvalidFrame,
        "transmit claim is not a valid Ethernet frame",
    ),
    (
        ReceiptError::FrameLengthOverflow,
        "transmit frame length exceeds the supported count range",
    ),
    (
        ReceiptError::MissingCommitment,
        "transmit receipt requires an expected frame commitment",
    ),
    (
        ReceiptError::MissingTransmitReceipt,
        "canary arrival requires a recorded transmit receipt",
    ),
    (
        ReceiptError::CommitmentMismatch,
        "transmit receipt frame hash does not match the expected frame commitment",
    ),
    (
        ReceiptError::CommitmentCanaryMismatch,
        "transmit commitment does not contain the exact planned canary",
    ),
    (
        ReceiptError::ConflictingCommitment,
        "expected frame commitment conflicts with evidence already recorded for this probe",
    ),
    (
        ReceiptError::LateCommitment,
        "expected frame commitment cannot be recorded after its transmit receipt",
    ),
    (
        ReceiptError::ZeroClockDomain,
        "clock domain must be nonzero",
    ),
    (
        ReceiptError::ZeroClockTicks,
        "local clock ticks must be nonzero",
    ),
    (
        ReceiptError::ZeroControllerEvent,
        "controller event must be nonzero",
    ),
    (
        ReceiptError::ZeroControllerRun,
        "controller event run ID must not be all zeroes",
    ),
    (
        ReceiptError::ControllerRunMismatch,
        "controller events must belong to one run",
    ),
    (
        ReceiptError::ControllerSequenceMismatch,
        "controller events must name one probe sequence",
    ),
    (
        ReceiptError::ControllerEventReuse { ordinal: 42 },
        "controller event ordinal 42 is already assigned to another operation",
    ),
    (
        ReceiptError::ClockDomainMismatch,
        "observation window local stamps use different clock domains",
    ),
    (
        ReceiptError::InvalidWindow,
        "observation window closes before it is armed",
    ),
    (
        ReceiptError::InvalidControllerOrder,
        "controller lifecycle events must be strictly ordered",
    ),
    (
        ReceiptError::CausalCoverageMissing,
        "observation window does not causally cover the transmit",
    ),
    (
        ReceiptError::InterfaceMismatch,
        "transmit interface does not match its commitment",
    ),
    (
        ReceiptError::SourceInterfaceMismatch,
        "transmit commitment does not use the planned source interface",
    ),
    (
        ReceiptError::DestinationInterfaceMismatch,
        "observation window does not use the planned destination interface",
    ),
    (
        ReceiptError::ObservationInterfaceMismatch,
        "canary observation interface does not match its receiver window",
    ),
    (
        ReceiptError::ObservationOutsideWindow,
        "canary observation stamp is outside its receiver window",
    ),
    (
        ReceiptError::ObservationScopeMismatch,
        "canary observation and receiver window use different scope",
    ),
    (
        ReceiptError::UnknownProbe,
        "receipt does not identify a planned probe",
    ),
    (
        ReceiptError::WrongReceiver,
        "observation receipt names the wrong receiver",
    ),
    (
        ReceiptError::ConflictingReceipt,
        "receipt conflicts with evidence already recorded for this probe",
    ),
];

#[test]
fn plan_error_display_contracts() -> TestResult {
    for &(error, expected) in PLAN_ERROR_CASES {
        assert_eq!(error.to_string(), expected);
    }
    let agent = AgentId::new([0x11; 16])?;
    assert_eq!(
        PlanError::DuplicateAgent { agent }.to_string(),
        format!("agent {agent:?} is declared more than once")
    );
    assert_eq!(
        PlanError::UnknownAgentSegment {
            agent,
            segment: SegmentId::new(1),
        }
        .to_string(),
        format!("agent {agent:?} points at unknown segment SegmentId(1)")
    );
    Ok(())
}

#[test]
fn planned_frame_and_evaluation_error_contracts() {
    let canary_err = PlannedFrameError::Canary(CanaryError::ZeroSequence);
    assert_eq!(
        canary_err.to_string(),
        "planned canary is invalid: canary sequence must be nonzero"
    );
    assert_eq!(
        canary_err.source().map(ToString::to_string).as_deref(),
        Some("canary sequence must be nonzero")
    );

    let key_err = PlannedFrameError::Key(KeyError::RunMismatch);
    assert_eq!(
        key_err.to_string(),
        "planned canary key scope is invalid: canary run is outside the session key scope"
    );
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
        frame_err.to_string(),
        "planned Ethernet frame is invalid: truncated Ethernet header: need 14 bytes, have 4"
    );
    assert_eq!(
        frame_err.source().map(ToString::to_string).as_deref(),
        Some("truncated Ethernet header: need 14 bytes, have 4")
    );

    for (error, expected) in [
        (
            PlannedFrameError::WrongEtherType,
            "planned frame does not use the canary EtherType",
        ),
        (
            PlannedFrameError::CanaryPayloadMismatch,
            "planned frame payload does not match the authenticated canary",
        ),
        (
            PlannedFrameError::FrameLengthOverflow,
            "planned frame length exceeds the supported count range",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
        assert!(error.source().is_none());
    }

    let from_decode = EvaluationError::from(DecodeError::InvalidTag);
    assert_eq!(
        from_decode,
        EvaluationError::Verification(DecodeError::InvalidTag)
    );
    let from_receipt = EvaluationError::from(ReceiptError::WrongReceiver);
    assert_eq!(
        from_receipt,
        EvaluationError::Receipt(ReceiptError::WrongReceiver)
    );
    assert_eq!(
        from_receipt.to_string(),
        "canary arrival claim is invalid: observation receipt names the wrong receiver"
    );
}

#[test]
fn receipt_error_display_contracts() {
    for &(error, expected) in RECEIPT_ERROR_CASES {
        assert_eq!(error.to_string(), expected);
    }
}
