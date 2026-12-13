use std::collections::BTreeSet;

use l2_canary::{AgentId, Canary, CanaryIdentity, RunId, encode};
use l2_segmentation::{
    EvaluationContext, EvaluationStatus, Evaluator, PlannedCanaryFrame, Probe, RuleExpectation,
    SegmentId, TxCommitment, TxReceipt, plan,
};

use super::support::{
    TestResult, clock, eth_frame, key_for, packet_ref, plan_input, tx_timing, win_receipt,
    win_timing,
};

// This fabric models only forwarding decisions needed by planner tests
struct VirtualFabric {
    allowed: BTreeSet<(SegmentId, SegmentId)>,
}

impl VirtualFabric {
    fn new(allowed: impl IntoIterator<Item = (SegmentId, SegmentId)>) -> Self {
        Self {
            allowed: allowed.into_iter().collect(),
        }
    }

    fn forward(&self, canary: Canary, source: SegmentId, destination: SegmentId) -> Option<Canary> {
        self.allowed
            .contains(&(source, destination))
            .then_some(canary)
    }
}

fn exercise_probe(fabric: &VirtualFabric, evaluator: &mut Evaluator, probe: Probe) -> TestResult {
    let canary = probe.canary()?;
    let run = canary.run_id().into_bytes();
    let seq = probe.sequence();
    let key = key_for(&canary)?;
    let payload = encode(&canary, &key)?;
    let planned_frame = PlannedCanaryFrame::from_probe(probe, &key, &eth_frame(&payload, 2))?;
    let window = win_receipt(
        run,
        seq,
        probe.destination_agent_id(),
        probe.destination_interface(),
        win_timing(
            run,
            seq,
            22,
            (90 + seq, 200 + seq),
            [seq * 10 + 1, seq * 10 + 5, seq * 10 + 7],
        )?,
        (0, true),
    )?;
    let commitment = TxCommitment::from_planned_frame(&planned_frame, probe.source_interface());
    evaluator.record_commitment(commitment)?;
    evaluator.record_tx(TxReceipt::new(
        run,
        seq,
        probe.source_interface(),
        commitment.frame_hash(),
        tx_timing(run, seq, 11, 100 + seq, seq * 10 + 3)?,
    )?)?;
    if let Some(received) =
        fabric.forward(canary, probe.source_segment(), probe.destination_segment())
    {
        let _ = evaluator.observe_wire(
            &encode(&received, &key)?,
            &key,
            window,
            probe.destination_interface(),
            clock(22, 150 + seq)?,
            packet_ref(0x88, seq)?,
        )?;
    } else {
        evaluator.record_window(window)?;
    }
    Ok(())
}

#[test]
fn fabric_preserves_and_evaluates_directions_independently() -> TestResult {
    let (source, destination) = (SegmentId::new(1), SegmentId::new(2));
    let identity = CanaryIdentity::new(
        RunId::from_recorded([1; 16])?,
        AgentId::new([2; 16])?,
        AgentId::new([3; 16])?,
    )?;
    let canary = Canary::new(identity, 1, [4; 16])?;
    let single = VirtualFabric::new([(source, destination)]);
    assert_eq!(single.forward(canary, source, destination), Some(canary));
    assert_eq!(single.forward(canary, destination, source), None);

    let input = plan_input(
        [1; 16],
        &[1, 2],
        &[(2, 1, 3), (3, 2, 4)],
        &[
            (1, 2, RuleExpectation::Deny, 1),
            (2, 1, RuleExpectation::Allow, 1),
        ],
    )?;
    let planned = plan(&input)?;
    let fabric = VirtualFabric::new([(destination, source)]);
    let mut evaluator = Evaluator::new(&planned);
    for probe in planned.probes() {
        exercise_probe(&fabric, &mut evaluator, *probe)?;
    }

    let report = evaluator.evaluate(&EvaluationContext::healthy());
    let status = |seg| {
        report
            .results()
            .iter()
            .find(|r| r.source() == seg)
            .map(l2_segmentation::RuleResult::status)
    };
    assert_eq!(
        (status(source), status(destination)),
        (Some(EvaluationStatus::Pass), Some(EvaluationStatus::Pass))
    );
    Ok(())
}
