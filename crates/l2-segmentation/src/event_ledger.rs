//! Per-consumer ownership tracking for controller causal events

use std::collections::HashMap;

use crate::{ControllerEvent, MAX_PROBES, ObservationWindowReceipt, ReceiptError, TxReceipt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EventRole {
    Transmit,
    WindowArm,
    WindowClose,
    WindowComplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EventOwner {
    sequence: u64,
    role: EventRole,
}

/// Bounded ownership ledger for one evaluator or assessment session
///
/// Exact duplicate evidence is idempotent. Reusing one controller ordinal for
/// another sequence or lifecycle role is rejected
#[derive(Clone, Debug, Default)]
pub struct ControllerEventLedger {
    owners: HashMap<([u8; 16], u64), EventOwner>,
}

impl ControllerEventLedger {
    /// Maximum distinct controller events tracked by one ledger (4 per max probe)
    pub const MAX_EVENTS: usize = MAX_PROBES * 4;

    /// Reserve the commit event carried by one transmit receipt
    ///
    /// # Errors
    /// Rejects an ordinal already owned by another operation or exceeding capacity
    pub fn reserve_transmit(&mut self, receipt: TxReceipt) -> Result<(), ReceiptError> {
        self.reserve(&[(receipt.committed_event(), EventRole::Transmit)])
    }

    /// Reserve all three lifecycle events carried by one receiver window
    ///
    /// # Errors
    /// Rejects an ordinal already owned by another operation or exceeding capacity
    pub fn reserve_window(
        &mut self,
        receipt: ObservationWindowReceipt,
    ) -> Result<(), ReceiptError> {
        let timing = receipt.timing();
        self.reserve(&[
            (timing.arm_ack(), EventRole::WindowArm),
            (timing.close_issued(), EventRole::WindowClose),
            (timing.complete(), EventRole::WindowComplete),
        ])
    }

    /// Reserve one transmit and its receiver window as one atomic bundle
    ///
    /// # Errors
    /// Rejects an ordinal already owned by another operation or exceeding capacity
    pub fn reserve_transmit_and_window(
        &mut self,
        transmit: TxReceipt,
        window: ObservationWindowReceipt,
    ) -> Result<(), ReceiptError> {
        let timing = window.timing();
        self.reserve(&[
            (transmit.committed_event(), EventRole::Transmit),
            (timing.arm_ack(), EventRole::WindowArm),
            (timing.close_issued(), EventRole::WindowClose),
            (timing.complete(), EventRole::WindowComplete),
        ])
    }

    fn reserve(&mut self, claims: &[(ControllerEvent, EventRole)]) -> Result<(), ReceiptError> {
        // Validate the whole group before changing ownership state
        let mut new_entries = 0_usize;
        for (index, (event, role)) in claims.iter().copied().enumerate() {
            if self.validate_claim(claims, index, event, role)? {
                new_entries += 1;
            }
        }
        if self.owners.len().saturating_add(new_entries) > Self::MAX_EVENTS {
            return Err(ReceiptError::ControllerEventLimitExceeded {
                maximum: Self::MAX_EVENTS,
            });
        }

        for (event, role) in claims.iter().copied() {
            self.owners.insert(
                (event.run_id(), event.ordinal()),
                EventOwner {
                    sequence: event.sequence(),
                    role,
                },
            );
        }
        Ok(())
    }

    // Returns true when this claim introduces a new key not yet stored or seen earlier in `claims`
    fn validate_claim(
        &self,
        claims: &[(ControllerEvent, EventRole)],
        index: usize,
        event: ControllerEvent,
        role: EventRole,
    ) -> Result<bool, ReceiptError> {
        let owner = EventOwner {
            sequence: event.sequence(),
            role,
        };
        let existing = self.owners.get(&(event.run_id(), event.ordinal()));
        if existing.is_some_and(|stored| *stored != owner) {
            return Err(ReceiptError::ControllerEventReuse {
                ordinal: event.ordinal(),
            });
        }
        let mut seen_earlier = false;
        for (other, other_role) in claims.iter().take(index).copied() {
            if other.run_id() == event.run_id() && other.ordinal() == event.ordinal() {
                if other.sequence() != owner.sequence || other_role != owner.role {
                    return Err(ReceiptError::ControllerEventReuse {
                        ordinal: event.ordinal(),
                    });
                }
                seen_earlier = true;
            }
        }
        Ok(existing.is_none() && !seen_earlier)
    }
}
