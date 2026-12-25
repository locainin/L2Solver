use l2_canary::ID_LEN;

use crate::ReceiptError;

/// Checked identity for one local monotonic clock domain
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ClockDomainId([u8; ID_LEN]);

impl ClockDomainId {
    /// Construct a nonzero clock-domain identity
    ///
    /// # Errors
    /// Returns [`ReceiptError::ZeroClockDomain`] for the reserved zero value
    pub fn new(value: [u8; ID_LEN]) -> Result<Self, ReceiptError> {
        if value.iter().all(|byte| *byte == 0) {
            Err(ReceiptError::ZeroClockDomain)
        } else {
            Ok(Self(value))
        }
    }

    /// Return the recorded clock-domain identity
    #[must_use]
    pub const fn get(self) -> [u8; ID_LEN] {
        self.0
    }
}

/// A checked timestamp from one local clock domain
///
/// The type deliberately does not implement [`Ord`] or [`PartialOrd`]. Local
/// ticks from separate hosts cannot be ordered safely by the type system
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ClockStamp {
    domain: ClockDomainId,
    ticks: u64,
}

impl ClockStamp {
    /// Construct one nonzero local clock stamp
    ///
    /// # Errors
    /// Returns a clock-domain or tick validation error
    pub const fn new(domain: ClockDomainId, ticks: u64) -> Result<Self, ReceiptError> {
        if ticks == 0 {
            return Err(ReceiptError::ZeroClockTicks);
        }
        Ok(Self { domain, ticks })
    }

    /// Return the local clock domain
    #[must_use]
    pub const fn domain(self) -> ClockDomainId {
        self.domain
    }

    /// Return the local monotonic tick value
    #[must_use]
    pub const fn ticks(self) -> u64 {
        self.ticks
    }
}

/// Checked event identity from the controller causal stream
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ControllerEvent {
    run_id: [u8; ID_LEN],
    sequence: u64,
    ordinal: u64,
}

impl ControllerEvent {
    /// Construct a nonzero controller event identity within one run
    ///
    /// # Errors
    /// Returns a validation error for a zero run or ordinal
    pub fn new(run_id: [u8; ID_LEN], sequence: u64, ordinal: u64) -> Result<Self, ReceiptError> {
        if run_id.iter().all(|byte| *byte == 0) {
            Err(ReceiptError::ZeroControllerRun)
        } else if sequence == 0 {
            Err(ReceiptError::ZeroSequence)
        } else if ordinal == 0 {
            Err(ReceiptError::ZeroControllerEvent)
        } else {
            Ok(Self {
                run_id,
                sequence,
                ordinal,
            })
        }
    }

    /// Return the run containing the controller event
    #[must_use]
    pub const fn run_id(self) -> [u8; ID_LEN] {
        self.run_id
    }

    /// Return the exact operation sequence owning this event
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Return the one-based causal ordinal
    #[must_use]
    pub const fn ordinal(self) -> u64 {
        self.ordinal
    }
}

/// Causal and local timing fields for one claimed transmit
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxTiming {
    local_commit: ClockStamp,
    committed: ControllerEvent,
}

impl TxTiming {
    /// Construct transmit timing from local and controller claims
    #[must_use]
    pub const fn new(local_commit: ClockStamp, committed: ControllerEvent) -> Self {
        Self {
            local_commit,
            committed,
        }
    }

    /// Return the local commit stamp
    #[must_use]
    pub const fn local_commit(self) -> ClockStamp {
        self.local_commit
    }

    /// Return the controller event that committed the transmit
    #[must_use]
    pub const fn committed_event(self) -> ControllerEvent {
        self.committed
    }
}

/// Local and controller timing for one bounded observation window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationWindowTiming {
    local_armed: ClockStamp,
    local_closed: ClockStamp,
    arm_ack: ControllerEvent,
    close_issued: ControllerEvent,
    complete: ControllerEvent,
}

impl ObservationWindowTiming {
    /// Construct checked local and causal window timing
    ///
    /// Local bounds are compared only after proving that they belong to the
    /// same domain. Controller events form the cross-host causal order
    ///
    /// # Errors
    /// Returns an error for mixed local domains, reversed local bounds, or
    /// equal/reversed controller lifecycle events
    pub fn new(
        local_armed: ClockStamp,
        local_closed: ClockStamp,
        arm_ack: ControllerEvent,
        close_issued: ControllerEvent,
        complete: ControllerEvent,
    ) -> Result<Self, ReceiptError> {
        if local_armed.domain() != local_closed.domain() {
            return Err(ReceiptError::ClockDomainMismatch);
        }
        if local_closed.ticks() < local_armed.ticks() {
            return Err(ReceiptError::InvalidWindow);
        }
        if arm_ack.run_id() != close_issued.run_id() || close_issued.run_id() != complete.run_id() {
            return Err(ReceiptError::ControllerRunMismatch);
        }
        if arm_ack.sequence() != close_issued.sequence()
            || close_issued.sequence() != complete.sequence()
        {
            return Err(ReceiptError::ControllerSequenceMismatch);
        }
        if !(arm_ack.ordinal() < close_issued.ordinal()
            && close_issued.ordinal() < complete.ordinal())
        {
            return Err(ReceiptError::InvalidControllerOrder);
        }
        Ok(Self {
            local_armed,
            local_closed,
            arm_ack,
            close_issued,
            complete,
        })
    }

    /// Return the local armed stamp
    #[must_use]
    pub const fn local_armed(self) -> ClockStamp {
        self.local_armed
    }

    /// Return the local closed stamp
    #[must_use]
    pub const fn local_closed(self) -> ClockStamp {
        self.local_closed
    }

    /// Return the controller arm acknowledgement event
    #[must_use]
    pub const fn arm_ack(self) -> ControllerEvent {
        self.arm_ack
    }

    /// Return the controller close-issued event
    #[must_use]
    pub const fn close_issued(self) -> ControllerEvent {
        self.close_issued
    }

    /// Return the controller completion event
    #[must_use]
    pub const fn complete(self) -> ControllerEvent {
        self.complete
    }
}
