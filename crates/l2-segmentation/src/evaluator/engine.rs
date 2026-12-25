//! Stateful evaluator implementation for authenticated canary observations

use std::{collections::HashMap, ops::Range};

use l2_canary::{Canary, SessionKey, UnverifiedCanary};

use crate::{
    AgentId, CanaryArrivalReceipt, ClockStamp, ControllerEventLedger, DirectedRule,
    EvaluationError, InterfaceBindingRequest, ObservationWindowReceipt, Plan, Probe, ReceiptError,
    RuleExpectation, TxCommitment, TxReceipt,
};

use super::types::{
    AbsenceEvidence, ArrivalEvidence, CaptureQuality, EvaluationContext, EvaluationReport,
    EvaluationStatus, ObservationDisposition, ObservationRejection, RuleResult,
};

#[derive(Clone, Copy, Debug, Default)]
struct ProbeState {
    commitment: Option<TxCommitment>,
    tx_receipt: Option<TxReceipt>,
    window: Option<ObservationWindowReceipt>,
    observed: bool,
    accepted: Option<ArrivalEvidence>,
}

/// Stateful bounded evaluator for one immutable plan
#[derive(Clone, Debug)]
pub struct Evaluator {
    plan: Plan,
    // Flat sequence-indexed storage (`sequence - 1`), bounded by `plan.probes().len()`
    probes: Vec<ProbeState>,
    // Highest accepted sequence per (source, destination) agent pair
    max_sequence: HashMap<(AgentId, AgentId), u64>,
    controller_events: ControllerEventLedger,
}

impl Evaluator {
    /// Construct an empty evaluator for a validated plan
    #[must_use]
    pub fn new(plan: &Plan) -> Self {
        Self {
            plan: plan.clone(),
            probes: vec![ProbeState::default(); plan.probes().len()],
            max_sequence: HashMap::new(),
            controller_events: ControllerEventLedger::default(),
        }
    }

    /// Return the plan being evaluated
    #[must_use]
    pub const fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Record the expected frame hash for one planned transmission
    ///
    /// Commitments are bounded by the plan's probe keys and must be recorded
    /// before the corresponding transmit receipt
    ///
    /// # Errors
    ///
    /// Rejects commitments outside the plan, conflicting hashes, or changes
    /// made after the transmit receipt is recorded
    pub fn record_commitment(&mut self, commitment: TxCommitment) -> Result<(), ReceiptError> {
        let Some((index, probe)) = self.probe_for_key(commitment.run_id(), commitment.sequence())
        else {
            return Err(ReceiptError::UnknownProbe);
        };
        // Segmentation probes always commit the exact authenticated canary
        let expected = probe
            .canary()
            .map_err(|_| ReceiptError::CommitmentCanaryMismatch)?;
        if commitment.planned_canary() != Some(expected) {
            return Err(ReceiptError::CommitmentCanaryMismatch);
        }
        if commitment.interface() != probe.source_interface() {
            return Err(ReceiptError::SourceInterfaceMismatch);
        }
        let Some(state) = self.probes.get_mut(index) else {
            return Err(ReceiptError::UnknownProbe);
        };
        // A receipt closes the commitment for this probe
        if state.tx_receipt.is_some() {
            return Err(ReceiptError::LateCommitment);
        }
        if let Some(existing) = state.commitment {
            return if existing == commitment {
                Ok(())
            } else {
                Err(ReceiptError::ConflictingCommitment)
            };
        }
        state.commitment = Some(commitment);
        Ok(())
    }

    /// Record a caller claim that one planned transmission committed
    ///
    /// # Errors
    ///
    /// Rejects receipts outside the plan, missing commitments, hash mismatches,
    /// or evidence that changes after recording
    pub fn record_tx(&mut self, receipt: TxReceipt) -> Result<(), ReceiptError> {
        let Some((index, _)) = self.probe_for_key(receipt.run_id(), receipt.sequence()) else {
            return Err(ReceiptError::UnknownProbe);
        };
        let Some(state) = self.probes.get(index) else {
            return Err(ReceiptError::UnknownProbe);
        };
        // A transmit receipt is meaningful only against predeclared frame material
        let Some(commitment) = state.commitment else {
            return Err(ReceiptError::MissingCommitment);
        };
        if commitment.interface() != receipt.interface() {
            return Err(ReceiptError::InterfaceMismatch);
        }
        if commitment.frame_hash() != receipt.frame_hash() {
            return Err(ReceiptError::CommitmentMismatch);
        }
        if let Some(existing) = state.tx_receipt {
            return if existing == receipt {
                Ok(())
            } else {
                Err(ReceiptError::ConflictingReceipt)
            };
        }
        self.controller_events.reserve_transmit(receipt)?;
        if let Some(state) = self.probes.get_mut(index) {
            state.tx_receipt = Some(receipt);
        }
        Ok(())
    }

    /// Record a receiver's bounded observation-window claim
    ///
    /// # Errors
    ///
    /// Rejects receipts outside the plan, for the wrong receiver, or conflicting evidence
    pub fn record_window(&mut self, receipt: ObservationWindowReceipt) -> Result<(), ReceiptError> {
        let Some((index, probe)) = self.probe_for_key(receipt.run_id(), receipt.sequence()) else {
            return Err(ReceiptError::UnknownProbe);
        };
        if receipt.receiver() != probe.destination_agent_id() {
            return Err(ReceiptError::WrongReceiver);
        }
        if receipt.receiver_interface() != probe.destination_interface() {
            return Err(ReceiptError::DestinationInterfaceMismatch);
        }
        if let Some(existing) = self.probes.get(index).and_then(|state| state.window) {
            return if existing == receipt {
                Ok(())
            } else {
                Err(ReceiptError::ConflictingReceipt)
            };
        }
        self.controller_events.reserve_window(receipt)?;
        if let Some(state) = self.probes.get_mut(index) {
            state.window = Some(receipt);
        }
        Ok(())
    }

    /// Verify and count one canary claimed at a concrete receiver observation point
    ///
    /// # Errors
    ///
    /// Returns an authentication error or rejects inconsistent receiver,
    /// interface, clock-domain, and local-window claims
    pub fn observe_wire(
        &mut self,
        input: &[u8],
        key: &SessionKey,
        window: ObservationWindowReceipt,
        observed_interface: InterfaceBindingRequest,
        observed_at: ClockStamp,
        evidence_packet: crate::PacketReference,
    ) -> Result<ObservationDisposition, EvaluationError> {
        let canary = l2_canary::verify(UnverifiedCanary::new(input), key)
            .map_err(EvaluationError::Verification)?;
        let fields = canary.as_canary();

        // Classify unrelated authenticated traffic before validating its claim
        let Some((index, probe)) = self.matching_probe(fields) else {
            return Ok(ObservationDisposition::Ignored(
                self.classify_mismatch(fields),
            ));
        };
        if window.receiver() != fields.destination_agent_id() {
            return Ok(ObservationDisposition::Ignored(
                ObservationRejection::WrongObservationPoint,
            ));
        }
        // Check duplicate before validating/recording the window so re-observed
        // probes under a later or different window remain Duplicate
        if self
            .probes
            .get(index)
            .is_some_and(|state| state.accepted.is_some())
        {
            return Ok(ObservationDisposition::Ignored(
                ObservationRejection::Duplicate,
            ));
        }
        if window.receiver_interface() != probe.destination_interface() {
            return Err(ReceiptError::DestinationInterfaceMismatch.into());
        }

        // Construct the complete claim before replay state can be mutated
        let arrival = CanaryArrivalReceipt::from_verified(
            canary,
            window,
            observed_interface,
            observed_at,
            evidence_packet,
        )?;
        let Some(state) = self.probes.get(index) else {
            return Err(ReceiptError::UnknownProbe.into());
        };
        let Some(transmit) = state.tx_receipt else {
            return Err(ReceiptError::MissingTransmitReceipt.into());
        };
        let Some(commitment) = state.commitment else {
            return Err(ReceiptError::MissingCommitment.into());
        };
        if !arrival.window().causally_covers(transmit) {
            return Err(ReceiptError::CausalCoverageMissing.into());
        }
        self.record_window(arrival.window())?;
        // Every valid destination arrival disproves absence, even when replay
        // classification later identifies the packet as stale
        if let Some(state) = self.probes.get_mut(index) {
            state.observed = true;
        }
        Ok(self.observe_arrival(
            index,
            &ArrivalEvidence::new(&arrival, &commitment, &transmit),
        ))
    }

    /// Build conservative results from all observations and collection facts
    #[must_use]
    pub fn evaluate(&self, context: &EvaluationContext) -> EvaluationReport {
        // Planner groups probes contiguously in exact rule order, enabling a single O(R+P) sweep
        let mut results = Vec::with_capacity(self.plan.rules().len());
        let mut cursor = 0_usize;
        let probes = self.plan.probes();
        for rule in self.plan.rules() {
            let start = cursor;
            while let Some(probe) = probes.get(cursor)
                && probe.source_segment() == rule.source
                && probe.destination_segment() == rule.destination
            {
                cursor += 1;
            }
            results.push(self.evaluate_rule(*rule, start..cursor, *context));
        }
        EvaluationReport {
            plan: self.plan.clone(),
            results,
        }
    }

    fn observe_arrival(
        &mut self,
        index: usize,
        evidence: &ArrivalEvidence,
    ) -> ObservationDisposition {
        let canary = evidence.canary();
        let pair = (canary.source_agent_id(), canary.destination_agent_id());
        let sequence = canary.sequence();
        if self
            .max_sequence
            .get(&pair)
            .is_some_and(|previous| sequence <= *previous)
        {
            return ObservationDisposition::Ignored(ObservationRejection::Stale);
        }
        self.max_sequence.insert(pair, sequence);
        if let Some(state) = self.probes.get_mut(index) {
            state.accepted = Some(*evidence);
        }
        ObservationDisposition::Accepted
    }

    fn probe_for_key(&self, run_id: [u8; 16], sequence: u64) -> Option<(usize, Probe)> {
        if run_id != *self.plan.run_id() || sequence == 0 {
            return None;
        }
        let index = usize::try_from(sequence - 1).ok()?;
        let probe = *self.plan.probes().get(index)?;
        (probe.sequence == sequence).then_some((index, probe))
    }

    fn matching_probe(&self, canary: &Canary) -> Option<(usize, Probe)> {
        let (index, probe) = self.probe_for_key(canary.run_id().into_bytes(), canary.sequence())?;
        let matches = probe.source_agent_id() == canary.source_agent_id()
            && probe.destination_agent_id() == canary.destination_agent_id()
            && probe.nonce == canary.nonce();
        matches.then_some((index, probe))
    }

    fn classify_mismatch(&self, canary: &Canary) -> ObservationRejection {
        if canary.run_id().into_bytes() != *self.plan.run_id() {
            return ObservationRejection::WrongRun;
        }
        // Check declared plan agents so reverse-direction canaries classify as WrongDirection
        let source_exists = self
            .plan
            .agents()
            .iter()
            .any(|agent| agent.id() == canary.source_agent_id());
        if !source_exists {
            return ObservationRejection::WrongSource;
        }
        let destination_exists = self
            .plan
            .agents()
            .iter()
            .any(|agent| agent.id() == canary.destination_agent_id());
        if !destination_exists {
            return ObservationRejection::WrongDestination;
        }
        let direction_exists = self.plan.probes().iter().any(|probe| {
            probe.source_agent_id() == canary.source_agent_id()
                && probe.destination_agent_id() == canary.destination_agent_id()
        });
        if !direction_exists {
            return ObservationRejection::WrongDirection;
        }
        let sequence_exists = self
            .probe_for_key(canary.run_id().into_bytes(), canary.sequence())
            .is_some_and(|(_, probe)| {
                probe.source_agent_id() == canary.source_agent_id()
                    && probe.destination_agent_id() == canary.destination_agent_id()
            });
        if !sequence_exists {
            return ObservationRejection::WrongSequence;
        }
        ObservationRejection::WrongNonce
    }

    fn evaluate_rule(
        &self,
        rule: DirectedRule,
        range: Range<usize>,
        context: EvaluationContext,
    ) -> RuleResult {
        let planned_attempts = range.len();
        let mut evidence = Vec::new();
        let mut absence_evidence = Vec::new();
        let mut missing_commitment = false;
        let mut missing_tx = false;
        let mut incomplete_window = false;

        let probes = self.plan.probes().get(range.clone()).unwrap_or_default();
        let records = self.probes.get(range).unwrap_or_default();
        for (probe, state) in probes.iter().zip(records) {
            if let Some(arrival) = state.accepted {
                evidence.push(arrival);
            }
            if !state.observed
                && let (Some(commitment), Some(transmit), Some(window)) =
                    (state.commitment, state.tx_receipt, state.window)
                && window.proves_complete_absence_for(transmit)
                && let Ok(canary) = probe.canary()
            {
                absence_evidence.push(AbsenceEvidence::new(canary, commitment, transmit, window));
            }
            missing_commitment |= state.commitment.is_none();
            missing_tx |= state.tx_receipt.is_none();
            incomplete_window |= match (state.tx_receipt, state.window) {
                (Some(transmit), Some(window)) => !window.proves_complete_absence_for(transmit),
                _ => true,
            };
        }

        let matching_receipts = evidence.len();
        // Accepted receipts are always a subset of the planned probes
        let missing_attempts = planned_attempts - matching_receipts;
        let mut limitations = Vec::new();
        let status = match rule.expectation {
            // Any destination-scoped arrival claim contradicts a deny rule
            RuleExpectation::Deny if matching_receipts > 0 => EvaluationStatus::Fail,
            // A validated plan always contains at least one probe per rule
            RuleExpectation::Deny
                if context.supports_absence_pass()
                    && absence_evidence.len() == planned_attempts =>
            {
                // Absence is meaningful only with healthy endpoints and capture
                limitations.push(String::from(
                    "only the tested canaries were assessed as blocked",
                ));
                EvaluationStatus::Pass
            }
            RuleExpectation::Deny => {
                append_context_limitations(&mut limitations, context);
                append_receipt_limitations(
                    &mut limitations,
                    missing_commitment,
                    missing_tx,
                    incomplete_window,
                );
                EvaluationStatus::Inconclusive
            }
            RuleExpectation::Allow if missing_attempts == 0 => {
                // Allow requires every planned attempt to arrive
                EvaluationStatus::Pass
            }
            RuleExpectation::Allow => {
                append_context_limitations(&mut limitations, context);
                limitations.push(String::from(
                    "one or more planned allow attempts had no matching receipt",
                ));
                EvaluationStatus::Inconclusive
            }
        };

        RuleResult {
            source: rule.source,
            destination: rule.destination,
            expectation: rule.expectation,
            status,
            planned_attempts,
            matching_receipts,
            missing_attempts,
            evidence,
            absence_evidence,
            limitations,
        }
    }
}

fn append_context_limitations(limitations: &mut Vec<String>, context: EvaluationContext) {
    if !context.sender_available {
        limitations.push(String::from("sender availability was incomplete"));
    }
    if !context.receiver_available {
        limitations.push(String::from("receiver availability was incomplete"));
    }
    match context.capture_quality {
        CaptureQuality::Complete => {}
        CaptureQuality::Incomplete => {
            limitations.push(String::from("capture quality was incomplete"));
        }
        CaptureQuality::Dropped => {
            limitations.push(String::from("capture reported dropped observations"));
        }
    }
    if context.cancelled {
        limitations.push(String::from("observation was cancelled before completion"));
    }
}

fn append_receipt_limitations(
    limitations: &mut Vec<String>,
    missing_commitment: bool,
    missing_tx: bool,
    incomplete_window: bool,
) {
    if missing_commitment {
        limitations.push(String::from(
            "one or more planned probes lack an expected transmit commitment",
        ));
    }
    if missing_tx {
        limitations.push(String::from(
            "one or more planned probes lack a committed transmit receipt",
        ));
    }
    if incomplete_window {
        limitations.push(String::from(
            "one or more receiver windows lack complete loss-free coverage of the committed send",
        ));
    }
}
