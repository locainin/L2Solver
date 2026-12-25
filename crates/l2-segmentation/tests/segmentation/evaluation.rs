use l2_canary::encode;
use l2_segmentation::{
    CaptureQuality, DirectedRule, EvaluationContext, EvaluationStatus, Evaluator,
    ObservationDisposition, ObservationRejection, PlanInput, RuleExpectation, SegmentId,
};
use sha2::{Digest, Sha256};

use super::support::{
    RUN, TestResult, first_result, healthy, healthy_status, iface, input_with_rule, key_for,
    observation_claim, observe, observe_after_transmit, packet_ref, plan_input, plan_with_rule,
    probe_at, record_transmit,
};

const fn ctx(
    sender: bool,
    receiver: bool,
    quality: CaptureQuality,
    cancelled: bool,
) -> EvaluationContext {
    EvaluationContext::new(sender, receiver, quality, cancelled)
}

fn evidence_refs(result: &l2_segmentation::RuleResult) -> Vec<l2_segmentation::PacketReference> {
    result
        .evidence()
        .iter()
        .copied()
        .map(l2_segmentation::ArrivalEvidence::packet_reference)
        .collect()
}

#[test]
fn deny_receipt_confirmed_failure_and_survives_cancellation() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Deny, 2)?;
    let mut evaluator = Evaluator::new(&planned);
    let first = probe_at(&planned, 0)?.canary()?;

    assert_eq!(
        observe(&mut evaluator, &first, 42)?,
        ObservationDisposition::Accepted
    );
    let report = evaluator.evaluate(&healthy());
    assert_eq!(report.plan(), &planned);
    let result = first_result(&report)?;
    assert_eq!(
        (result.source(), result.destination(), result.expectation()),
        (SegmentId::new(1), SegmentId::new(2), RuleExpectation::Deny)
    );
    assert_eq!(result.status(), EvaluationStatus::Fail);
    assert_eq!(
        (
            result.planned_attempts(),
            result.matching_receipts(),
            result.missing_attempts()
        ),
        (2, 1, 1)
    );
    let evidence = result
        .evidence()
        .first()
        .ok_or("missing arrival evidence")?;
    assert_eq!(evidence.packet_reference(), packet_ref(0x88, 42)?);
    assert_eq!(evidence.canary(), first);
    assert_eq!(evidence.frame_sha256(), evidence.commitment().frame_hash());
    assert_eq!(evidence.frame_sha256(), evidence.transmit().frame_hash());
    assert_eq!(evidence.arrival().canary(), first);
    assert_eq!(
        (
            evidence.source_interface(),
            evidence.observation_interface()
        ),
        (iface(1)?, iface(2)?)
    );
    assert_eq!(
        (
            evidence.observed_at().domain().get(),
            evidence.observed_at().ticks()
        ),
        ([0x44; 16], 150)
    );
    let wire = encode(&first, &key_for(&first)?)?;
    assert_eq!(
        evidence.canary_wire_sha256(),
        <[u8; 32]>::from(Sha256::digest(wire))
    );
    let win = evidence.window().timing();
    assert_eq!(
        (
            evidence.transmit_event().ordinal(),
            win.arm_ack().ordinal(),
            win.close_issued().ordinal(),
            win.complete().ordinal()
        ),
        (13, 11, 15, 17)
    );
    assert_eq!(result.absence_evidence(), []);

    // Cancellation must not mask an already-observed deny failure
    let cancelled = evaluator.evaluate(&ctx(true, true, CaptureQuality::Complete, true));
    let cancelled_result = first_result(&cancelled)?;
    assert_eq!(cancelled.overall_status(), EvaluationStatus::Fail);
    assert_eq!(cancelled_result.status(), EvaluationStatus::Fail);
    assert_eq!(
        (
            cancelled_result.matching_receipts(),
            cancelled_result.missing_attempts()
        ),
        (1, 1)
    );
    assert_eq!(evidence_refs(cancelled_result), [packet_ref(0x88, 42)?]);
    Ok(())
}

#[test]
fn absence_receipt_requires_complete_uncancelled_deny_to_pass() -> TestResult {
    for (expectation, attempts, healthy_status_expected) in [
        (RuleExpectation::Deny, 1, EvaluationStatus::Pass),
        (RuleExpectation::Deny, 2, EvaluationStatus::Inconclusive),
        (RuleExpectation::Allow, 1, EvaluationStatus::Inconclusive),
    ] {
        let planned = plan_with_rule(expectation, attempts)?;
        let mut evaluator = Evaluator::new(&planned);
        let first = probe_at(&planned, 0)?.canary()?;
        let key = key_for(&first)?;
        let wire = encode(&first, &key)?;
        record_transmit(&mut evaluator, &first, &key, &wire)?;
        evaluator.record_window(observation_claim(&first)?.0)?;

        let report = evaluator.evaluate(&healthy());
        let result = first_result(&report)?;
        assert_eq!(result.status(), healthy_status_expected);
        assert_eq!(
            (result.absence_evidence().len(), result.matching_receipts()),
            (1, 0)
        );
        let absence = result
            .absence_evidence()
            .first()
            .ok_or("missing absence evidence")?;
        assert_eq!(absence.frame_sha256(), absence.commitment().frame_hash());
        assert_eq!(
            absence.transmit_event(),
            absence.transmit().committed_event()
        );

        // Cancellation prevents a deny pass even when all receipts are present
        let cancelled = evaluator.evaluate(&ctx(true, true, CaptureQuality::Complete, true));
        let cancelled_result = first_result(&cancelled)?;
        assert_eq!(cancelled_result.status(), EvaluationStatus::Inconclusive);
        assert_eq!(cancelled_result.absence_evidence().len(), 1);
        if expectation == RuleExpectation::Deny && attempts == 1 {
            assert_eq!(
                cancelled_result.limitations(),
                ["observation was cancelled before completion"]
            );
            let dropped = evaluator.evaluate(&ctx(true, true, CaptureQuality::Dropped, false));
            assert_eq!(
                first_result(&dropped)?.limitations(),
                ["capture reported dropped observations"]
            );
        }
    }
    Ok(())
}

#[test]
fn cross_source_packet_identity() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Deny, 2)?;
    let mut evaluator = Evaluator::new(&planned);
    for (index, probe) in planned.probes().iter().enumerate() {
        let canary = probe.canary()?;
        let key = key_for(&canary)?;
        let wire = encode(&canary, &key)?;
        record_transmit(&mut evaluator, &canary, &key, &wire)?;
        let (window, interface, observed_at) = observation_claim(&canary)?;
        evaluator.observe_wire(
            &wire,
            &key,
            window,
            interface,
            observed_at,
            packet_ref(u8::try_from(index)? + 0x41, 1)?,
        )?;
    }

    let report = evaluator.evaluate(&healthy());
    assert_eq!(
        evidence_refs(first_result(&report)?),
        [packet_ref(0x41, 1)?, packet_ref(0x42, 1)?]
    );
    Ok(())
}

#[test]
fn deny_without_execution_evidence_inconclusive() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Deny, 2)?;
    let report = Evaluator::new(&planned).evaluate(&healthy());
    let result = first_result(&report)?;
    assert_eq!(result.status(), EvaluationStatus::Inconclusive);
    assert_eq!(
        (
            result.planned_attempts(),
            result.matching_receipts(),
            result.missing_attempts()
        ),
        (2, 0, 2)
    );
    for expected in [
        "one or more planned probes lack a committed transmit receipt",
        "one or more receiver windows lack complete loss-free coverage of the committed send",
    ] {
        assert!(result.limitations().iter().any(|value| value == expected));
    }

    for (context, limitation) in [
        (
            ctx(false, true, CaptureQuality::Complete, false),
            "sender availability was incomplete",
        ),
        (
            ctx(true, false, CaptureQuality::Complete, false),
            "receiver availability was incomplete",
        ),
        (
            ctx(true, true, CaptureQuality::Incomplete, false),
            "capture quality was incomplete",
        ),
        (
            ctx(true, true, CaptureQuality::Dropped, false),
            "capture reported dropped observations",
        ),
        (
            ctx(true, true, CaptureQuality::Complete, true),
            "observation was cancelled before completion",
        ),
    ] {
        let report = Evaluator::new(&planned).evaluate(&context);
        let result = first_result(&report)?;
        assert_eq!(result.status(), EvaluationStatus::Inconclusive);
        assert!(result.limitations().iter().any(|value| value == limitation));
    }
    Ok(())
}

#[test]
fn allow_requires_all_planned_receipts() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Allow, 2)?;
    let mut evaluator = Evaluator::new(&planned);
    assert_eq!(
        observe(&mut evaluator, &probe_at(&planned, 0)?.canary()?, 70)?,
        ObservationDisposition::Accepted
    );
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);

    assert_eq!(
        observe(&mut evaluator, &probe_at(&planned, 1)?.canary()?, 71)?,
        ObservationDisposition::Accepted
    );
    let report = evaluator.evaluate(&healthy());
    let result = first_result(&report)?;
    assert_eq!(result.status(), EvaluationStatus::Pass);
    assert_eq!(
        (
            result.planned_attempts(),
            result.matching_receipts(),
            result.missing_attempts()
        ),
        (2, 2, 0)
    );
    assert_eq!(result.limitations(), [] as [String; 0]);
    assert_eq!(
        evidence_refs(result),
        [packet_ref(0x88, 70)?, packet_ref(0x88, 71)?]
    );
    Ok(())
}

#[test]
fn evaluation_scoped_each_direction() -> TestResult {
    let input = plan_input(
        RUN,
        &[1, 2, 3],
        &[(1, 1, 1), (2, 2, 2), (3, 3, 3)],
        &[
            (1, 2, RuleExpectation::Allow, 1),
            (1, 3, RuleExpectation::Allow, 1),
        ],
    )?;
    let planned = l2_segmentation::plan(&input)?;
    let mut evaluator = Evaluator::new(&planned);
    for (idx, pkt) in [(0, 201), (1, 202)] {
        assert_eq!(
            observe(&mut evaluator, &probe_at(&planned, idx)?.canary()?, pkt)?,
            ObservationDisposition::Accepted
        );
    }

    let report = evaluator.evaluate(&healthy());
    let r0 = report.results().first().ok_or("missing first result")?;
    let r1 = report.results().get(1).ok_or("missing second result")?;
    let e0 = r0.evidence().first().ok_or("missing first evidence")?;
    let e1 = r1.evidence().first().ok_or("missing second evidence")?;
    assert_eq!(
        (
            r0.planned_attempts(),
            r0.matching_receipts(),
            r0.missing_attempts()
        ),
        (1, 1, 0)
    );
    assert_eq!((r1.planned_attempts(), r1.matching_receipts()), (1, 1));
    assert_eq!(
        (e0.packet_reference(), e1.packet_reference()),
        (packet_ref(0x88, 201)?, packet_ref(0x88, 202)?)
    );
    assert_ne!(e0.observation_interface(), e1.observation_interface());
    Ok(())
}

#[test]
fn duplicate_stale_receipts_rejected() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Allow, 2)?;
    let mut evaluator = Evaluator::new(&planned);
    let first = probe_at(&planned, 0)?.canary()?;
    let second = probe_at(&planned, 1)?.canary()?;
    let (k1, k2) = (key_for(&first)?, key_for(&second)?);
    let (w1, w2) = (encode(&first, &k1)?, encode(&second, &k2)?);
    record_transmit(&mut evaluator, &first, &k1, &w1)?;
    record_transmit(&mut evaluator, &second, &k2, &w2)?;

    assert_eq!(
        observe_after_transmit(&mut evaluator, &second, &k2, &w2, 92)?,
        ObservationDisposition::Accepted
    );
    assert_eq!(
        observe_after_transmit(&mut evaluator, &first, &k1, &w1, 91)?,
        ObservationDisposition::Ignored(ObservationRejection::Stale)
    );
    assert_eq!(
        observe_after_transmit(&mut evaluator, &second, &k2, &w2, 99)?,
        ObservationDisposition::Ignored(ObservationRejection::Duplicate)
    );
    let report = evaluator.evaluate(&healthy());
    let result = first_result(&report)?;
    assert_eq!(result.matching_receipts(), 1);
    assert_eq!(evidence_refs(result), [packet_ref(0x88, 92)?]);
    assert_eq!(result.absence_evidence(), []);
    Ok(())
}

#[test]
fn overall_status_conservative_and_empty_plan_inconclusive() -> TestResult {
    let mut input = input_with_rule(RuleExpectation::Deny, 1)?;
    input.rules.push(DirectedRule::new(
        SegmentId::new(2),
        SegmentId::new(1),
        RuleExpectation::Allow,
        1,
    ));
    let planned = l2_segmentation::plan(&input)?;
    assert_eq!(
        Evaluator::new(&planned)
            .evaluate(&healthy())
            .overall_status(),
        EvaluationStatus::Inconclusive
    );

    let empty = l2_segmentation::plan(&PlanInput::for_replay(RUN)?)?;
    let report = Evaluator::new(&empty).evaluate(&healthy());
    assert_eq!(report.plan(), &empty);
    assert_eq!(report.overall_status(), EvaluationStatus::Inconclusive);
    assert_eq!(report.results(), []);
    Ok(())
}

#[test]
fn absence_pass_matrix() {
    assert!(EvaluationContext::healthy().supports_absence_pass());
    for sender in [false, true] {
        for receiver in [false, true] {
            for quality in [
                CaptureQuality::Complete,
                CaptureQuality::Incomplete,
                CaptureQuality::Dropped,
            ] {
                for cancelled in [false, true] {
                    let context = ctx(sender, receiver, quality, cancelled);
                    let expected = sender
                        && receiver
                        && matches!(quality, CaptureQuality::Complete)
                        && !cancelled;
                    assert_eq!(context.supports_absence_pass(), expected);
                }
            }
        }
    }
}

#[test]
fn status_precedence() -> TestResult {
    let mut input = input_with_rule(RuleExpectation::Deny, 1)?;
    input.rules.push(DirectedRule::new(
        SegmentId::new(2),
        SegmentId::new(1),
        RuleExpectation::Allow,
        1,
    ));
    let planned = l2_segmentation::plan(&input)?;
    let deny_canary = probe_at(&planned, 0)?.canary()?;
    let allow_canary = probe_at(&planned, 1)?.canary()?;

    // Pass + Inconclusive yields Inconclusive regardless of which rule passed first
    let mut allow_pass_eval = Evaluator::new(&planned);
    assert_eq!(
        observe(&mut allow_pass_eval, &allow_canary, 301)?,
        ObservationDisposition::Accepted
    );
    assert_eq!(
        allow_pass_eval.evaluate(&healthy()).overall_status(),
        EvaluationStatus::Inconclusive
    );

    // Allow with all planned receipts still passes even under degraded or cancelled context
    let degraded = ctx(false, false, CaptureQuality::Dropped, true);
    let allow_result = allow_pass_eval
        .evaluate(&degraded)
        .results()
        .get(1)
        .ok_or("missing allow result")?
        .status();
    assert_eq!(allow_result, EvaluationStatus::Pass);

    // All rules passing (Deny Pass + Allow Pass) yields overall Pass
    let deny_key = key_for(&deny_canary)?;
    let deny_wire = encode(&deny_canary, &deny_key)?;
    record_transmit(&mut allow_pass_eval, &deny_canary, &deny_key, &deny_wire)?;
    allow_pass_eval.record_window(observation_claim(&deny_canary)?.0)?;
    assert_eq!(
        allow_pass_eval.evaluate(&healthy()).overall_status(),
        EvaluationStatus::Pass
    );

    // Deny Pass + Allow Inconclusive yields Inconclusive
    let mut deny_pass_eval = Evaluator::new(&planned);
    record_transmit(&mut deny_pass_eval, &deny_canary, &deny_key, &deny_wire)?;
    deny_pass_eval.record_window(observation_claim(&deny_canary)?.0)?;
    assert_eq!(
        deny_pass_eval.evaluate(&healthy()).overall_status(),
        EvaluationStatus::Inconclusive
    );

    // Fail dominates both Pass and Inconclusive
    let mut fail_and_pass = Evaluator::new(&planned);
    assert_eq!(
        observe(&mut fail_and_pass, &allow_canary, 302)?,
        ObservationDisposition::Accepted
    );
    assert_eq!(
        observe(&mut fail_and_pass, &deny_canary, 303)?,
        ObservationDisposition::Accepted
    );
    assert_eq!(
        fail_and_pass.evaluate(&healthy()).overall_status(),
        EvaluationStatus::Fail
    );
    Ok(())
}

#[test]
fn stale_deny_disproves_absence() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Deny, 2)?;
    let mut evaluator = Evaluator::new(&planned);
    let first = probe_at(&planned, 0)?.canary()?;
    let second = probe_at(&planned, 1)?.canary()?;
    let (k1, k2) = (key_for(&first)?, key_for(&second)?);
    let (w1, w2) = (encode(&first, &k1)?, encode(&second, &k2)?);
    record_transmit(&mut evaluator, &first, &k1, &w1)?;
    record_transmit(&mut evaluator, &second, &k2, &w2)?;

    assert_eq!(
        observe_after_transmit(&mut evaluator, &second, &k2, &w2, 402)?,
        ObservationDisposition::Accepted
    );
    assert_eq!(
        observe_after_transmit(&mut evaluator, &first, &k1, &w1, 401)?,
        ObservationDisposition::Ignored(ObservationRejection::Stale)
    );
    let report = evaluator.evaluate(&healthy());
    let result = first_result(&report)?;
    assert_eq!(result.status(), EvaluationStatus::Fail);
    assert_eq!(result.matching_receipts(), 1);
    assert_eq!(result.absence_evidence(), []);
    Ok(())
}
