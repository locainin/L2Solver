//! Session state representation and clock or budget helpers

use std::collections::BTreeMap;

use l2_segmentation::{ClockStamp, ControllerEventLedger, TxCommitment};

use crate::{
    AddressFamily, AgentId, ArmReceipt, AssessmentPlan, AuthenticatedCanaryReceipt, BudgetTimebase,
    CheckKind, CleanupReceipt, NeighborTransitionReceipt, OriginalBindingReceipt, PrecheckReceipt,
    StimulusId, StimulusReceipt,
};

use super::{
    budget::{CheckBudgetUsage, TxUsage, next_tx_usage, report_usage},
    lifecycle::AssessmentPhase,
    support::CanaryKey,
};

/// Execution environment qualification for an on-path assessment session
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ExecutionQualification {
    /// Offline replay or claim-only mode; never qualifies physical verdicts
    #[default]
    ReplayOnly,
    /// Isolated Linux namespace harness with a wired backend executor
    IsolatedNamespace {
        /// Identifier of the qualified isolated backend
        backend: &'static str,
    },
    /// Qualified live physical or lab executor backend
    LiveQualified {
        /// Identifier of the qualified live backend
        backend: &'static str,
    },
}

impl ExecutionQualification {
    /// Return whether this qualification permits physical verdicts for one check
    #[must_use]
    pub const fn qualifies(self, check: CheckKind) -> bool {
        match self {
            Self::ReplayOnly => false,
            Self::IsolatedNamespace { .. } => matches!(
                check,
                CheckKind::ArpSpoofSusceptibility
                    | CheckKind::GratuitousArp
                    | CheckKind::GatewayConflict
                    | CheckKind::HostConflict
            ),
            Self::LiveQualified { .. } => matches!(
                check,
                CheckKind::ArpSpoofSusceptibility
                    | CheckKind::GratuitousArp
                    | CheckKind::GatewayConflict
                    | CheckKind::HostConflict
                    | CheckKind::NdpSpoofSusceptibility
                    | CheckKind::RaGuard
            ),
        }
    }

    /// Return the backend label when this session has a qualified executor
    #[must_use]
    pub const fn backend(self) -> Option<&'static str> {
        match self {
            Self::ReplayOnly => None,
            Self::IsolatedNamespace { backend } | Self::LiveQualified { backend } => Some(backend),
        }
    }

    /// Return whether this session is restricted to replay-only evaluation
    #[must_use]
    pub const fn is_replay_only(self) -> bool {
        matches!(self, Self::ReplayOnly)
    }
}

/// Stateful bounded session; it owns no socket, key, interface, or transmitter
#[derive(Clone, Debug)]
pub struct AssessmentSession {
    pub(super) plan: AssessmentPlan,
    pub(super) qualification: ExecutionQualification,
    pub(super) phase: AssessmentPhase,
    pub(super) precheck: Option<PrecheckReceipt>,
    pub(super) originals: BTreeMap<(AgentId, AddressFamily), OriginalBindingReceipt>,
    pub(super) arms: BTreeMap<(AgentId, AddressFamily), ArmReceipt>,
    pub(super) stimuli: BTreeMap<StimulusId, StimulusReceipt>,
    pub(super) transitions: BTreeMap<StimulusId, NeighborTransitionReceipt>,
    pub(super) canaries: BTreeMap<CanaryKey, AuthenticatedCanaryReceipt>,
    pub(super) cleanup: BTreeMap<(AgentId, AddressFamily), CleanupReceipt>,
    pub(super) controller_events: ControllerEventLedger,
    pub(super) timebase: BudgetTimebase,
    pub(super) budget_started_at: Option<ClockStamp>,
    pub(super) last_receipt_at: Option<ClockStamp>,
    pub(super) resource_usage: BTreeMap<CheckKind, TxUsage>,
}

impl AssessmentSession {
    pub(super) fn validate_receipt_time(
        &self,
        received_at: ClockStamp,
        cleanup: bool,
    ) -> Result<(), crate::SessionError> {
        if received_at.domain() != self.timebase.domain() {
            return Err(crate::SessionError::ReceiptClockDomainMismatch {
                expected: self.timebase.domain(),
                actual: received_at.domain(),
            });
        }
        if let Some(previous) = self.last_receipt_at
            && received_at.ticks() < previous.ticks()
        {
            return Err(crate::SessionError::ReceiptClockMovedBackwards {
                previous: previous.ticks(),
                actual: received_at.ticks(),
            });
        }
        if !cleanup {
            self.validate_duration(received_at)?;
        }
        Ok(())
    }

    fn validate_duration(&self, received_at: ClockStamp) -> Result<(), crate::SessionError> {
        let Some(started_at) = self.budget_started_at else {
            return Ok(());
        };
        let Some(duration_limit) = self
            .plan
            .checks()
            .iter()
            .map(|check| check.descriptor().duration_budget_millis())
            .min()
        else {
            return Ok(());
        };
        let elapsed_ticks = u128::from(received_at.ticks())
            .checked_sub(u128::from(started_at.ticks()))
            .ok_or_else(|| crate::SessionError::ReceiptClockMovedBackwards {
                previous: started_at.ticks(),
                actual: received_at.ticks(),
            })?;
        let limit_ticks =
            u128::from(duration_limit) * u128::from(self.timebase.ticks_per_millisecond());
        if elapsed_ticks > limit_ticks {
            return Err(crate::SessionError::DurationBudgetExceeded {
                elapsed_ticks,
                limit_ticks,
            });
        }
        Ok(())
    }

    pub(super) const fn accept_receipt_time(&mut self, received_at: ClockStamp) {
        if self.budget_started_at.is_none() {
            self.budget_started_at = Some(received_at);
        }
        self.last_receipt_at = Some(received_at);
    }

    pub(super) fn next_tx_usage(
        &self,
        check: CheckKind,
        commitment: TxCommitment,
    ) -> Result<TxUsage, crate::SessionError> {
        let current = self.resource_usage.get(&check).copied().unwrap_or_default();
        next_tx_usage(&self.plan, check, current, commitment)
    }

    pub(super) fn accept_tx_usage(&mut self, check: CheckKind, usage: TxUsage) {
        self.resource_usage.insert(check, usage);
    }

    /// Return accepted transmit use and cleanup reserve for one selected check
    #[must_use]
    pub fn budget_usage(&self, check: CheckKind) -> CheckBudgetUsage {
        let usage = self.resource_usage.get(&check).copied().unwrap_or_default();
        let elapsed_millis = self.elapsed_millis();
        report_usage(&self.plan, check, usage, elapsed_millis)
    }

    fn elapsed_millis(&self) -> Option<u64> {
        let started_at = self.budget_started_at?;
        let last_at = self.last_receipt_at?;
        let elapsed = last_at.ticks().checked_sub(started_at.ticks())?;
        Some(elapsed / self.timebase.ticks_per_millisecond())
    }
}
