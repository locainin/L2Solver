//! Structurally checked controller and observation claims
//!
//! Public constructors validate field relationships only. These values do not
//! prove that a helper, physical agent, interface, or kernel produced them

mod timing;

pub use timing::{ClockDomainId, ClockStamp, ControllerEvent, ObservationWindowTiming, TxTiming};

use l2_canary::{Canary, ID_LEN, VerifiedCanary};
use l2_capture::PacketReference;
use l2_helper_protocol::InterfaceBindingRequest;

use crate::{AgentId, PlannedCanaryFrame, ReceiptError, planned_frame::frame_digest_and_len};

/// Semantic subject bound to one exact planned transmission
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitmentSubject {
    /// The bytes are structurally valid but have no protocol-specific meaning
    UnboundFrameClaim,
    /// The bytes carry this exact authenticated canary
    Canary(Canary),
}

/// Checked expected hash and interface for one exact planned transmission
///
/// A commitment records the complete frame digest and the interface binding
/// that a future send boundary must use
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxCommitment {
    run_id: [u8; ID_LEN],
    sequence: u64,
    interface: InterfaceBindingRequest,
    frame_hash: [u8; 32],
    frame_length: u64,
    subject: CommitmentSubject,
}

impl TxCommitment {
    /// Derive a generic frame commitment from the exact complete bytes
    ///
    /// # Errors
    /// Rejects a sentinel run identity, sequence zero, or invalid Ethernet frame
    pub fn from_frame_claim(
        run_id: [u8; ID_LEN],
        sequence: u64,
        interface: InterfaceBindingRequest,
        frame: &[u8],
    ) -> Result<Self, ReceiptError> {
        if run_id.iter().all(|byte| *byte == 0) {
            return Err(ReceiptError::ZeroRunId);
        }
        if sequence == 0 {
            return Err(ReceiptError::ZeroSequence);
        }
        // Commitments represent complete frames, not arbitrary digest claims
        l2_core::decode(frame).map_err(|_| ReceiptError::InvalidFrame)?;
        let (frame_hash, frame_length) =
            frame_digest_and_len(frame).ok_or(ReceiptError::FrameLengthOverflow)?;
        if frame_hash.iter().all(|byte| *byte == 0) {
            return Err(ReceiptError::ZeroFrameHash);
        }
        Ok(Self {
            run_id,
            sequence,
            interface,
            frame_hash,
            frame_length,
            subject: CommitmentSubject::UnboundFrameClaim,
        })
    }

    /// Bind a canary commitment to one checked planned frame
    #[must_use]
    pub const fn from_planned_frame(
        frame: &PlannedCanaryFrame,
        interface: InterfaceBindingRequest,
    ) -> Self {
        let canary = frame.canary();
        Self {
            run_id: canary.run_id().into_bytes(),
            sequence: canary.sequence(),
            interface,
            frame_hash: frame.frame_hash(),
            frame_length: frame.frame_length(),
            subject: CommitmentSubject::Canary(canary),
        }
    }

    /// Return the committed run identity
    #[must_use]
    pub const fn run_id(self) -> [u8; ID_LEN] {
        self.run_id
    }

    /// Return the one-based planned probe sequence
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Return the expected send-interface binding
    #[must_use]
    pub const fn interface(self) -> InterfaceBindingRequest {
        self.interface
    }

    /// Return the expected exact frame hash
    #[must_use]
    pub const fn frame_hash(self) -> [u8; 32] {
        self.frame_hash
    }

    /// Return the exact byte count committed for this frame
    #[must_use]
    pub const fn frame_length(self) -> u64 {
        self.frame_length
    }

    /// Return the exact canary bound into this commitment, when present
    #[must_use]
    pub const fn planned_canary(self) -> Option<Canary> {
        match self.subject {
            CommitmentSubject::Canary(canary) => Some(canary),
            CommitmentSubject::UnboundFrameClaim => None,
        }
    }

    /// Return what protocol meaning, if any, is bound to the exact bytes
    #[must_use]
    pub const fn subject(self) -> CommitmentSubject {
        self.subject
    }
}

/// A caller-supplied claim that one planned frame reached a send boundary
///
/// Construction checks structure only. A future execution boundary must issue
/// an opaque authority receipt before this can prove physical or kernel activity
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxReceipt {
    run_id: [u8; ID_LEN],
    sequence: u64,
    interface: InterfaceBindingRequest,
    frame_hash: [u8; 32],
    timing: TxTiming,
}

impl TxReceipt {
    /// Construct a structurally checked transmit claim
    ///
    /// # Errors
    /// Rejects sentinel identities, sequence zero, or an empty hash
    pub fn new(
        run_id: [u8; ID_LEN],
        sequence: u64,
        interface: InterfaceBindingRequest,
        frame_hash: [u8; 32],
        timing: TxTiming,
    ) -> Result<Self, ReceiptError> {
        if run_id.iter().all(|byte| *byte == 0) {
            return Err(ReceiptError::ZeroRunId);
        }
        if sequence == 0 {
            return Err(ReceiptError::ZeroSequence);
        }
        if frame_hash.iter().all(|byte| *byte == 0) {
            return Err(ReceiptError::ZeroFrameHash);
        }
        if timing.committed_event().run_id() != run_id {
            return Err(ReceiptError::ControllerRunMismatch);
        }
        if timing.committed_event().sequence() != sequence {
            return Err(ReceiptError::ControllerSequenceMismatch);
        }
        Ok(Self {
            run_id,
            sequence,
            interface,
            frame_hash,
            timing,
        })
    }

    /// Return the committed run identity
    #[must_use]
    pub const fn run_id(self) -> [u8; ID_LEN] {
        self.run_id
    }

    /// Return the one-based planned probe sequence
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Return the claimed interface binding used for the send
    #[must_use]
    pub const fn interface(self) -> InterfaceBindingRequest {
        self.interface
    }

    /// Return the claimed exact frame hash handed to the send boundary
    #[must_use]
    pub const fn frame_hash(self) -> [u8; 32] {
        self.frame_hash
    }

    /// Return the typed local and controller timing evidence
    #[must_use]
    pub const fn timing(self) -> TxTiming {
        self.timing
    }

    /// Return the controller event that committed the send
    #[must_use]
    pub const fn committed_event(self) -> ControllerEvent {
        self.timing.committed_event()
    }

    /// Return the local stamp captured when the send committed
    #[must_use]
    pub const fn local_commit(self) -> ClockStamp {
        self.timing.local_commit()
    }
}

/// A caller-supplied claim about one bounded receiver interval
///
/// Construction does not attest that the named receiver or interface collected
/// traffic. It only keeps later causal and structural checks explicit
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationWindowReceipt {
    run_id: [u8; ID_LEN],
    sequence: u64,
    receiver: AgentId,
    receiver_interface: InterfaceBindingRequest,
    timing: ObservationWindowTiming,
    capture_loss: u64,
    complete: bool,
}

impl ObservationWindowReceipt {
    /// Construct a structurally checked receiver-window claim
    ///
    /// # Errors
    /// Rejects sentinel identities or timing values rejected by
    /// [`ObservationWindowTiming::new`]
    pub fn new(
        run_id: [u8; ID_LEN],
        sequence: u64,
        receiver: AgentId,
        receiver_interface: InterfaceBindingRequest,
        timing: ObservationWindowTiming,
        capture_loss: u64,
        complete: bool,
    ) -> Result<Self, ReceiptError> {
        if run_id.iter().all(|byte| *byte == 0) {
            return Err(ReceiptError::ZeroRunId);
        }
        if sequence == 0 {
            return Err(ReceiptError::ZeroSequence);
        }
        if timing.arm_ack().run_id() != run_id {
            return Err(ReceiptError::ControllerRunMismatch);
        }
        if timing.arm_ack().sequence() != sequence {
            return Err(ReceiptError::ControllerSequenceMismatch);
        }
        Ok(Self {
            run_id,
            sequence,
            receiver,
            receiver_interface,
            timing,
            capture_loss,
            complete,
        })
    }

    /// Return the committed run identity
    #[must_use]
    pub const fn run_id(self) -> [u8; ID_LEN] {
        self.run_id
    }

    /// Return the one-based planned probe sequence
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Return the expected receiver identity
    #[must_use]
    pub const fn receiver(self) -> AgentId {
        self.receiver
    }

    /// Return the interface claimed by the receiver window
    #[must_use]
    pub const fn receiver_interface(self) -> InterfaceBindingRequest {
        self.receiver_interface
    }

    /// Return the typed local and controller timing fields
    #[must_use]
    pub const fn timing(self) -> ObservationWindowTiming {
        self.timing
    }

    /// Return the local armed stamp
    #[must_use]
    pub const fn armed_at(self) -> ClockStamp {
        self.timing.local_armed()
    }

    /// Return the local closed stamp
    #[must_use]
    pub const fn closed_at(self) -> ClockStamp {
        self.timing.local_closed()
    }

    /// Return capture records lost during the interval
    #[must_use]
    pub const fn capture_loss(self) -> u64 {
        self.capture_loss
    }

    /// Return whether the controller completed the interval
    #[must_use]
    pub const fn complete(self) -> bool {
        self.complete
    }

    /// Return whether the controller event chain covers the committed send
    /// causally
    #[must_use]
    pub fn causally_covers(self, transmit: TxReceipt) -> bool {
        // Constructors already guarantee arm_ack.run_id == self.run_id,
        // transmit.committed_event.run_id == transmit.run_id, and close_issued < complete
        self.run_id == transmit.run_id
            && self.sequence == transmit.sequence
            && self.timing.arm_ack().ordinal() < transmit.committed_event().ordinal()
            && transmit.committed_event().ordinal() < self.timing.close_issued().ordinal()
    }

    /// Return whether the supplied claims structurally support causal absence
    #[must_use]
    pub fn proves_complete_absence_for(self, transmit: TxReceipt) -> bool {
        self.complete && self.capture_loss == 0 && self.causally_covers(transmit)
    }
}

/// An authenticated canary tied to one claimed receiver observation point
///
/// This type prevents a source or independent TAP observation from being
/// confused with destination arrival by requiring receiver, interface, and
/// local-window agreement. It remains a structurally checked caller claim
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanaryArrivalReceipt {
    verified: VerifiedCanary,
    receiver: AgentId,
    window: ObservationWindowReceipt,
    observed_interface: InterfaceBindingRequest,
    observed_at: ClockStamp,
    evidence_packet: PacketReference,
}

impl CanaryArrivalReceipt {
    /// Bind authenticated bytes to the receiver that claims the observation
    ///
    /// # Errors
    /// Rejects mismatched run, probe, receiver, interface, clock domain, local
    /// window bounds, or a zero evidence reference
    pub fn from_verified(
        verified: VerifiedCanary,
        window: ObservationWindowReceipt,
        observed_interface: InterfaceBindingRequest,
        observed_at: ClockStamp,
        evidence_packet: PacketReference,
    ) -> Result<Self, ReceiptError> {
        let canary = *verified.as_canary();
        if window.run_id() != canary.run_id().into_bytes() || window.sequence() != canary.sequence()
        {
            return Err(ReceiptError::ObservationScopeMismatch);
        }
        if window.receiver() != canary.destination_agent_id() {
            return Err(ReceiptError::WrongReceiver);
        }
        if window.receiver_interface() != observed_interface {
            return Err(ReceiptError::ObservationInterfaceMismatch);
        }
        if observed_at.domain() != window.armed_at().domain() {
            return Err(ReceiptError::ClockDomainMismatch);
        }
        if observed_at.ticks() < window.armed_at().ticks()
            || observed_at.ticks() > window.closed_at().ticks()
        {
            return Err(ReceiptError::ObservationOutsideWindow);
        }
        Ok(Self {
            verified,
            receiver: window.receiver(),
            window,
            observed_interface,
            observed_at,
            evidence_packet,
        })
    }

    /// Return the authenticated canary fields
    #[must_use]
    pub const fn canary(self) -> Canary {
        self.verified.into_canary()
    }

    /// Return the receiver that claims the destination observation
    #[must_use]
    pub const fn receiver(self) -> AgentId {
        self.receiver
    }

    /// Return the checked receiver window
    #[must_use]
    pub const fn window(self) -> ObservationWindowReceipt {
        self.window
    }

    /// Return the interface claimed as the observation point
    #[must_use]
    pub const fn observed_interface(self) -> InterfaceBindingRequest {
        self.observed_interface
    }

    /// Return the receiver-local observation stamp
    #[must_use]
    pub const fn observed_at(self) -> ClockStamp {
        self.observed_at
    }

    /// Return the packet evidence reference
    #[must_use]
    pub const fn evidence_packet(self) -> PacketReference {
        self.evidence_packet
    }

    /// Return the digest of the exact authenticated canary payload
    #[must_use]
    pub const fn wire_sha256(self) -> [u8; 32] {
        self.verified.wire_sha256()
    }
}
