use serde::{Deserialize, Serialize};
use wifi_core::MacAddress;

use crate::{AuditError, RiskClass, Severity, WirelessCheckDescriptor, catalog::active_descriptor};

const MAX_ACTIVE_DETAIL_BYTES: usize = 512;
const MAX_ACTIVE_EVIDENCE_SEQUENCES: usize = 64;

/// Bounded execution outcome for one active wireless check
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ActiveCheckOutcome {
    /// Active check verified the expected wireless protection
    Pass,
    /// Active check directly observed a wireless policy or isolation failure
    Fail,
    /// Active check could not establish a clean pass or fail verdict
    Inconclusive,
}

/// Unvalidated parameters used to construct one [`ActiveCheckObservation`]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveCheckObservationInput {
    pub check_id: String,
    pub outcome: ActiveCheckOutcome,
    pub packets_sent: u16,
    pub duration_ms: u32,
    pub participating_agents: u8,
    pub observation_complete: bool,
    pub summary: String,
    pub observed: String,
}

/// Validated observation from executing one bounded active wireless check
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActiveCheckObservation {
    id: &'static str,
    outcome: ActiveCheckOutcome,
    packets_sent: u16,
    duration_ms: u32,
    participating_agents: u8,
    observation_complete: bool,
    target_bssid: MacAddress,
    severity: Severity,
    summary: String,
    observed: String,
    evidence_sequences: Vec<u64>,
}

impl ActiveCheckObservation {
    /// Construct and validate one active wireless check observation against the static catalog
    ///
    /// # Errors
    /// Returns [`AuditError`] when the check ID is unknown, any budget or agent
    /// prerequisite is violated, or required summary/observed detail is invalid
    pub fn new(input: ActiveCheckObservationInput) -> Result<Self, AuditError> {
        let descriptor = active_descriptor(&input.check_id)
            .ok_or(AuditError::UnknownActiveCheck(input.check_id))?;
        let severity = match descriptor.risk() {
            RiskClass::SafeActive | RiskClass::Stateful => Severity::High,
        };
        let observation = Self {
            id: descriptor.id(),
            outcome: input.outcome,
            packets_sent: input.packets_sent,
            duration_ms: input.duration_ms,
            participating_agents: input.participating_agents,
            observation_complete: input.observation_complete,
            target_bssid: MacAddress::new([0; 6]),
            severity,
            summary: input.summary,
            observed: input.observed,
            evidence_sequences: Vec::new(),
        };
        observation.validate()?;
        Ok(observation)
    }

    /// Associate the observed target BSSID with this active check observation
    #[must_use]
    pub const fn with_target_bssid(mut self, target_bssid: MacAddress) -> Self {
        self.target_bssid = target_bssid;
        self
    }

    /// Override the finding severity reported when this observation fails or is inconclusive
    #[must_use]
    pub const fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// Attach bounded frame sequence numbers supporting this observation
    ///
    /// # Errors
    /// Returns [`AuditError::AssessmentLimit`] when too many sequence numbers are supplied
    pub fn with_evidence_sequences(mut self, sequences: Vec<u64>) -> Result<Self, AuditError> {
        if sequences.len() > MAX_ACTIVE_EVIDENCE_SEQUENCES {
            return Err(AuditError::AssessmentLimit {
                field: "active evidence sequences",
                count: sequences.len(),
                maximum: MAX_ACTIVE_EVIDENCE_SEQUENCES,
            });
        }
        self.evidence_sequences = sequences;
        Ok(self)
    }

    /// Return the canonical catalog identifier
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    /// Return the executed check outcome
    #[must_use]
    pub const fn outcome(&self) -> ActiveCheckOutcome {
        self.outcome
    }

    /// Return the transmitted packet count recorded for this check
    #[must_use]
    pub const fn packets_sent(&self) -> u16 {
        self.packets_sent
    }

    /// Return the elapsed execution duration in milliseconds
    #[must_use]
    pub const fn duration_ms(&self) -> u32 {
        self.duration_ms
    }

    /// Return the number of participating controlled radio agents
    #[must_use]
    pub const fn participating_agents(&self) -> u8 {
        self.participating_agents
    }

    /// Return whether observation remained complete across the active window
    #[must_use]
    pub const fn observation_complete(&self) -> bool {
        self.observation_complete
    }

    /// Return the target BSSID recorded for this active check
    #[must_use]
    pub const fn target_bssid(&self) -> MacAddress {
        self.target_bssid
    }

    /// Return the finding severity associated with this observation
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Return the concise check summary
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// Return the observed active behavior detail
    #[must_use]
    pub fn observed(&self) -> &str {
        &self.observed
    }

    /// Return the supporting capture sequence numbers
    #[must_use]
    pub fn evidence_sequences(&self) -> &[u64] {
        &self.evidence_sequences
    }

    pub(crate) fn validate(&self) -> Result<&'static WirelessCheckDescriptor, AuditError> {
        let descriptor = active_descriptor(self.id)
            .ok_or_else(|| AuditError::UnknownActiveCheck(self.id.to_owned()))?;
        if self.packets_sent > descriptor.packet_budget() {
            return Err(AuditError::ActiveBudgetExceeded {
                check: descriptor.id(),
                field: "packets",
                actual: u64::from(self.packets_sent),
                limit: u64::from(descriptor.packet_budget()),
            });
        }
        if descriptor.requires_transmit()
            && self.packets_sent == 0
            && (self.observation_complete || self.outcome != ActiveCheckOutcome::Inconclusive)
        {
            return Err(AuditError::InvalidActiveObservation(
                "transmission-required active checks cannot complete or conclude with zero packets sent",
            ));
        }
        if self.duration_ms > descriptor.duration_ms() {
            return Err(AuditError::ActiveBudgetExceeded {
                check: descriptor.id(),
                field: "duration_ms",
                actual: u64::from(self.duration_ms),
                limit: u64::from(descriptor.duration_ms()),
            });
        }
        if self.participating_agents < descriptor.required_agents() {
            return Err(AuditError::InsufficientActiveAgents {
                check: descriptor.id(),
                actual: self.participating_agents,
                required: descriptor.required_agents(),
            });
        }
        validate_text("active summary", &self.summary)?;
        validate_text("active observed detail", &self.observed)?;
        if self.evidence_sequences.len() > MAX_ACTIVE_EVIDENCE_SEQUENCES {
            return Err(AuditError::AssessmentLimit {
                field: "active evidence sequences",
                count: self.evidence_sequences.len(),
                maximum: MAX_ACTIVE_EVIDENCE_SEQUENCES,
            });
        }
        Ok(descriptor)
    }
}

fn validate_text(field: &'static str, text: &str) -> Result<(), AuditError> {
    if text.trim().is_empty() {
        return Err(AuditError::InvalidActiveObservation(
            "summary and observed details must be non-empty",
        ));
    }
    if text.len() > MAX_ACTIVE_DETAIL_BYTES {
        return Err(AuditError::AssessmentLimit {
            field,
            count: text.len(),
            maximum: MAX_ACTIVE_DETAIL_BYTES,
        });
    }
    Ok(())
}
