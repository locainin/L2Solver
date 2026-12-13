use core::fmt;
use std::collections::BTreeSet;

use wifi_audit::{
    ActiveCheckObservation, ActiveCheckObservationInput, ActiveCheckOutcome, AuditError, Severity,
    WirelessCheckDescriptor, active_descriptor,
};
use wifi_core::MacAddress;

use crate::{CaptureInput, CaptureReport, LabError, VirtualAir};

const NS_PER_MS: u64 = 1_000_000;

/// One bounded active probe frame scheduled over [`VirtualAir`]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveProbe {
    timestamp_ns: u64,
    frequency_mhz: u16,
    input: CaptureInput,
}

impl ActiveProbe {
    /// Construct one scheduled probe frame
    #[must_use]
    pub const fn new(timestamp_ns: u64, frequency_mhz: u16, input: CaptureInput) -> Self {
        Self {
            timestamp_ns,
            frequency_mhz,
            input,
        }
    }

    /// Return the probe transmission timestamp in nanoseconds
    #[must_use]
    pub const fn timestamp_ns(&self) -> u64 {
        self.timestamp_ns
    }

    /// Return the probe channel center frequency in megahertz
    #[must_use]
    pub const fn frequency_mhz(&self) -> u16 {
        self.frequency_mhz
    }

    /// Return the raw frame payload carried by this probe
    #[must_use]
    pub const fn input(&self) -> &CaptureInput {
        &self.input
    }
}

/// Expected propagation of active probes to participating observer radios
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveProbeExpectation {
    /// Isolation or segmentation expects observer radios not to receive transmitted probes
    Blocked,
    /// Enforcement or association expects observer radios to receive transmitted probes
    Observed,
}

/// Bounded multi-radio active check scenario executed over [`VirtualAir`]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveCheckScenario {
    check_id: String,
    target_bssid: MacAddress,
    transmitter_radio: u16,
    observer_radios: Vec<u16>,
    expected_delivery: ActiveProbeExpectation,
    probes: Vec<ActiveProbe>,
    summary: String,
    severity: Option<Severity>,
}

impl ActiveCheckScenario {
    /// Create a new scenario targeting one catalogued active wireless check
    #[must_use]
    pub fn new(
        check_id: impl Into<String>,
        target_bssid: MacAddress,
        transmitter_radio: u16,
        observer_radios: Vec<u16>,
        expected_delivery: ActiveProbeExpectation,
        probes: Vec<ActiveProbe>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            target_bssid,
            transmitter_radio,
            observer_radios,
            expected_delivery,
            probes,
            summary: summary.into(),
            severity: None,
        }
    }

    /// Override the finding severity when this scenario fails or is inconclusive
    #[must_use]
    pub const fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    /// Return the catalog check identifier
    #[must_use]
    pub fn check_id(&self) -> &str {
        &self.check_id
    }

    /// Return the target BSSID under evaluation
    #[must_use]
    pub const fn target_bssid(&self) -> MacAddress {
        self.target_bssid
    }

    /// Return the transmitting controlled radio identity
    #[must_use]
    pub const fn transmitter_radio(&self) -> u16 {
        self.transmitter_radio
    }

    /// Return the observing controlled radio identities
    #[must_use]
    pub fn observer_radios(&self) -> &[u16] {
        &self.observer_radios
    }

    /// Return whether probes are expected to be blocked or observed
    #[must_use]
    pub const fn expected_delivery(&self) -> ActiveProbeExpectation {
        self.expected_delivery
    }

    /// Return the scheduled probe frames
    #[must_use]
    pub fn probes(&self) -> &[ActiveProbe] {
        &self.probes
    }

    /// Return the operator summary describing the check expectation
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }
}

/// Complete bounded execution artifact returned by [`run_active_check`]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveCheckRun {
    observation: ActiveCheckObservation,
    capture_report: CaptureReport,
    probe_sequences: Vec<u64>,
    observer_hits: usize,
}

impl ActiveCheckRun {
    /// Return the validated `wifi-audit` active check observation
    #[must_use]
    pub const fn observation(&self) -> &ActiveCheckObservation {
        &self.observation
    }

    /// Consume the run and return its validated `wifi-audit` observation
    #[must_use]
    pub fn into_observation(self) -> ActiveCheckObservation {
        self.observation
    }

    /// Return the full deterministic virtual-air capture report
    #[must_use]
    pub const fn capture_report(&self) -> &CaptureReport {
        &self.capture_report
    }

    /// Return the assigned capture sequence numbers for transmitted probes
    #[must_use]
    pub fn probe_sequences(&self) -> &[u64] {
        &self.probe_sequences
    }

    /// Return the number of probe observations recorded by observer radios
    #[must_use]
    pub const fn observer_hits(&self) -> usize {
        self.observer_hits
    }
}

/// Validation or execution errors from running a bounded active check in `wifi-lab`
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActiveCheckError {
    UnknownCheck(String),
    UnknownRadio {
        radio: u16,
    },
    EmptyProbes {
        check: &'static str,
    },
    InsufficientAgents {
        check: &'static str,
        actual: u8,
        required: u8,
    },
    PacketBudgetExceeded {
        check: &'static str,
        attempted: usize,
        limit: u16,
    },
    DurationBudgetExceeded {
        check: &'static str,
        actual_ms: u64,
        limit_ms: u32,
    },
    Lab(LabError),
    Audit(AuditError),
}

impl fmt::Display for ActiveCheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCheck(id) => write!(formatter, "unknown active wireless check: {id}"),
            Self::UnknownRadio { radio } => {
                write!(formatter, "virtual radio {radio} is not registered")
            }
            Self::EmptyProbes { check } => {
                write!(
                    formatter,
                    "active wireless check {check} requires at least one probe"
                )
            }
            Self::InsufficientAgents {
                check,
                actual,
                required,
            } => write!(
                formatter,
                "active wireless check {check} has {actual} radios, requiring at least {required}"
            ),
            Self::PacketBudgetExceeded {
                check,
                attempted,
                limit,
            } => write!(
                formatter,
                "active wireless check {check} attempted {attempted} probes, exceeding budget {limit}"
            ),
            Self::DurationBudgetExceeded {
                check,
                actual_ms,
                limit_ms,
            } => write!(
                formatter,
                "active wireless check {check} duration {actual_ms} ms exceeds budget {limit_ms} ms"
            ),
            Self::Lab(error) => write!(formatter, "virtual air error: {error}"),
            Self::Audit(error) => write!(formatter, "wireless audit validation error: {error}"),
        }
    }
}

impl std::error::Error for ActiveCheckError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Lab(error) => Some(error),
            Self::Audit(error) => Some(error),
            _ => None,
        }
    }
}

/// Execute one bounded multi-radio active wireless check over [`VirtualAir`]
///
/// Enforces the catalog descriptor's packet, duration, and participating-radio
/// budgets before scheduling probes onto a staged copy of `air`
///
/// # Errors
/// Returns [`ActiveCheckError`] when the check ID, participating radios, packet
/// count, duration horizon, virtual-air limits, or observation metadata are invalid
pub fn run_active_check(
    air: &VirtualAir,
    scenario: &ActiveCheckScenario,
) -> Result<ActiveCheckRun, ActiveCheckError> {
    let descriptor = active_descriptor(scenario.check_id())
        .ok_or_else(|| ActiveCheckError::UnknownCheck(scenario.check_id().to_owned()))?;
    let agents = validate_radios(air, scenario, descriptor)?;
    let packets_sent = validate_packets(scenario, descriptor)?;
    let duration_ms = validate_duration(air, scenario, &agents, descriptor)?;

    let mut staged = air.clone();
    let mut probe_sequences = Vec::with_capacity(scenario.probes().len());
    for probe in scenario.probes() {
        let sequence = staged
            .add_capture(
                probe.timestamp_ns(),
                probe.frequency_mhz(),
                probe.input().clone(),
            )
            .map_err(ActiveCheckError::Lab)?;
        probe_sequences.push(sequence);
    }
    let report = staged.run().map_err(ActiveCheckError::Lab)?;

    let evaluation = evaluate_probe_delivery(air, scenario, &probe_sequences, &report);
    let participating_agents = u8::try_from(agents.len()).unwrap_or(u8::MAX);
    let mut observation = ActiveCheckObservation::new(ActiveCheckObservationInput {
        check_id: descriptor.id().to_owned(),
        outcome: evaluation.outcome,
        packets_sent,
        duration_ms,
        participating_agents,
        observation_complete: evaluation.observation_complete,
        summary: scenario.summary().to_owned(),
        observed: evaluation.observed,
    })
    .map_err(ActiveCheckError::Audit)?
    .with_target_bssid(scenario.target_bssid())
    .with_evidence_sequences(probe_sequences.clone())
    .map_err(ActiveCheckError::Audit)?;
    if let Some(severity) = scenario.severity {
        observation = observation.with_severity(severity);
    }

    Ok(ActiveCheckRun {
        observation,
        capture_report: report,
        probe_sequences,
        observer_hits: evaluation.observer_hits,
    })
}

fn validate_radios(
    air: &VirtualAir,
    scenario: &ActiveCheckScenario,
    descriptor: &WirelessCheckDescriptor,
) -> Result<BTreeSet<u16>, ActiveCheckError> {
    let mut participating = BTreeSet::new();
    if air.radio(scenario.transmitter_radio()).is_none() {
        return Err(ActiveCheckError::UnknownRadio {
            radio: scenario.transmitter_radio(),
        });
    }
    participating.insert(scenario.transmitter_radio());
    for &radio_id in scenario.observer_radios() {
        if air.radio(radio_id).is_none() {
            return Err(ActiveCheckError::UnknownRadio { radio: radio_id });
        }
        participating.insert(radio_id);
    }
    let actual = u8::try_from(participating.len()).unwrap_or(u8::MAX);
    if actual < descriptor.required_agents() {
        return Err(ActiveCheckError::InsufficientAgents {
            check: descriptor.id(),
            actual,
            required: descriptor.required_agents(),
        });
    }
    Ok(participating)
}

fn validate_packets(
    scenario: &ActiveCheckScenario,
    descriptor: &WirelessCheckDescriptor,
) -> Result<u16, ActiveCheckError> {
    let count = scenario.probes().len();
    if descriptor.requires_transmit() && count == 0 {
        return Err(ActiveCheckError::EmptyProbes {
            check: descriptor.id(),
        });
    }
    if count > usize::from(descriptor.packet_budget()) {
        return Err(ActiveCheckError::PacketBudgetExceeded {
            check: descriptor.id(),
            attempted: count,
            limit: descriptor.packet_budget(),
        });
    }
    u16::try_from(count).map_err(|_| ActiveCheckError::PacketBudgetExceeded {
        check: descriptor.id(),
        attempted: count,
        limit: descriptor.packet_budget(),
    })
}

fn validate_duration(
    air: &VirtualAir,
    scenario: &ActiveCheckScenario,
    agents: &BTreeSet<u16>,
    descriptor: &WirelessCheckDescriptor,
) -> Result<u32, ActiveCheckError> {
    let mut max_span_ns = 0_u64;
    for &radio_id in agents {
        if let Some(radio) = air.radio(radio_id) {
            max_span_ns = max_span_ns.max(radio.scheduled_ns());
        }
    }
    if let (Some(min_ts), Some(max_ts)) = (
        scenario
            .probes()
            .iter()
            .map(ActiveProbe::timestamp_ns)
            .min(),
        scenario
            .probes()
            .iter()
            .map(ActiveProbe::timestamp_ns)
            .max(),
    ) {
        max_span_ns = max_span_ns.max(max_ts.saturating_sub(min_ts));
    }
    let actual_ms = max_span_ns.div_ceil(NS_PER_MS);
    if actual_ms > u64::from(descriptor.duration_ms()) {
        return Err(ActiveCheckError::DurationBudgetExceeded {
            check: descriptor.id(),
            actual_ms,
            limit_ms: descriptor.duration_ms(),
        });
    }
    u32::try_from(actual_ms).map_err(|_| ActiveCheckError::DurationBudgetExceeded {
        check: descriptor.id(),
        actual_ms,
        limit_ms: descriptor.duration_ms(),
    })
}

struct DeliveryEvaluation {
    outcome: ActiveCheckOutcome,
    observation_complete: bool,
    observer_hits: usize,
    observed: String,
}

fn evaluate_probe_delivery(
    air: &VirtualAir,
    scenario: &ActiveCheckScenario,
    probe_sequences: &[u64],
    report: &CaptureReport,
) -> DeliveryEvaluation {
    let observers: Vec<u16> = if scenario.observer_radios().is_empty() {
        vec![scenario.transmitter_radio()]
    } else {
        scenario.observer_radios().to_vec()
    };
    let mut observer_hits = 0_usize;
    let mut observed_sequences = BTreeSet::new();
    for obs in report.observations() {
        if probe_sequences.contains(&obs.sequence()) && observers.contains(&obs.radio_id()) {
            observer_hits += 1;
            observed_sequences.insert(obs.sequence());
        }
    }
    let probe_losses = report
        .losses()
        .iter()
        .filter(|loss| probe_sequences.contains(&loss.sequence()))
        .count();
    // VirtualAir modeling assumption: active dwell on any frequency models an isolated observer
    // radio that remained listening during the probe window rather than missing the window entirely
    let observers_tuned = scenario.probes().iter().all(|probe| {
        observers.iter().all(|&radio_id| {
            air.radio(radio_id)
                .is_some_and(|radio| radio.is_tuned(probe.timestamp_ns()))
        })
    });
    if probe_losses > 0 || !observers_tuned {
        return DeliveryEvaluation {
            outcome: ActiveCheckOutcome::Inconclusive,
            observation_complete: false,
            observer_hits,
            observed: format!(
                "incomplete active observation ({probe_losses} lost probes, observers_tuned={observers_tuned})"
            ),
        };
    }
    classify_complete_delivery(
        scenario.expected_delivery(),
        probe_sequences.len(),
        observed_sequences.len(),
        observer_hits,
    )
}

fn classify_complete_delivery(
    expected: ActiveProbeExpectation,
    probe_count: usize,
    distinct_observed: usize,
    observer_hits: usize,
) -> DeliveryEvaluation {
    match expected {
        ActiveProbeExpectation::Blocked => {
            if distinct_observed > 0 {
                DeliveryEvaluation {
                    outcome: ActiveCheckOutcome::Fail,
                    observation_complete: true,
                    observer_hits,
                    observed: format!(
                        "blocked probe reached observer radios ({distinct_observed} of {probe_count} probe(s), {observer_hits} observation(s))"
                    ),
                }
            } else {
                DeliveryEvaluation {
                    outcome: ActiveCheckOutcome::Pass,
                    observation_complete: true,
                    observer_hits: 0,
                    observed: String::from(
                        "zero probes reached observer radios during complete tuned observation",
                    ),
                }
            }
        }
        ActiveProbeExpectation::Observed => {
            if distinct_observed == probe_count {
                DeliveryEvaluation {
                    outcome: ActiveCheckOutcome::Pass,
                    observation_complete: true,
                    observer_hits,
                    observed: format!(
                        "observer radios captured all {distinct_observed} of {probe_count} expected probe(s) ({observer_hits} observation(s))"
                    ),
                }
            } else {
                DeliveryEvaluation {
                    outcome: ActiveCheckOutcome::Fail,
                    observation_complete: true,
                    observer_hits,
                    observed: format!(
                        "expected probe delivery failed ({distinct_observed} of {probe_count} distinct probe(s) observed, {observer_hits} total observation(s))"
                    ),
                }
            }
        }
    }
}
