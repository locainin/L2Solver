//! Bounded RFC 5171 UDLD probe planning and execution

use std::{
    fmt,
    num::{NonZeroU8, NonZeroU32},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
};

use super::{UdldFlags, UdldIdentity, UdldObservation, UdldOpcode, UdldReport, wire};

const MIN_INTERVAL: Duration = Duration::from_millis(100);
const MAX_INTERVAL: Duration = Duration::from_secs(1);

/// Largest finite UDLD sequence admitted by one assessment
pub const UDLD_MAX_SENDS: u8 = 8;

/// A typed UDLD assessment cannot be prepared
#[derive(Debug)]
pub enum UdldError {
    /// Device, port, or device-name fields are empty, oversized, or non-printable
    InvalidIdentity,
    /// A local identity cannot also be advertised as its own neighbor echo
    IdenticalIdentity,
    /// The message or timeout interval is outside the supported wire profile
    InvalidProtocolInterval,
    /// The finite transmit interval is outside 100 ms through one second
    InvalidSendInterval,
    /// The count, sequence range, or timeout cannot admit the finite sequence
    InvalidSchedule,
    /// The canonical PDU cannot fit a UDLD TLV or IEEE 802.3 length field
    LengthOverflow,
    /// The Ethernet encoder rejected the canonical UDLD PDU
    Encode(l2_core::EncodeError),
}

impl fmt::Display for UdldError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentity => output.write_str(
                "UDLD device, port, and device-name identifiers must be bounded printable ASCII",
            ),
            Self::IdenticalIdentity => {
                output.write_str("UDLD local and echoed neighbor identities must differ")
            }
            Self::InvalidProtocolInterval => {
                output.write_str("UDLD protocol intervals must be between 1 and 90 seconds")
            }
            Self::InvalidSendInterval => {
                output.write_str("UDLD send interval must be between 100 and 1000 milliseconds")
            }
            Self::InvalidSchedule => output
                .write_str("UDLD sequence exceeds the finite send, sequence, or timeout budget"),
            Self::LengthOverflow => output.write_str("UDLD PDU exceeds a wire-format length field"),
            Self::Encode(error) => write!(output, "cannot encode UDLD PDU: {error}"),
        }
    }
}

impl std::error::Error for UdldError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::InvalidIdentity
            | Self::IdenticalIdentity
            | Self::InvalidProtocolInterval
            | Self::InvalidSendInterval
            | Self::InvalidSchedule
            | Self::LengthOverflow => None,
        }
    }
}

/// Finite typed UDLD probe/echo sequence and correlated peer collection
#[derive(Clone, Debug)]
pub struct UdldProbe {
    source_mac: MacAddress,
    opcode: UdldOpcode,
    flags: UdldFlags,
    local: UdldIdentity,
    device_name: Vec<u8>,
    echo_peer: Option<UdldIdentity>,
    message_interval: NonZeroU8,
    timeout_interval: Option<NonZeroU8>,
    initial_sequence: NonZeroU32,
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frames: Vec<Vec<u8>>,
}

impl UdldProbe {
    /// Prepare an exact finite RFC 5171 probe or echo sequence
    ///
    /// # Errors
    /// Rejects ambiguous identities, invalid intervals, unbounded schedules, or encoding errors
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor keeps every typed UDLD scope field explicit"
    )]
    pub fn new(
        source_mac: MacAddress,
        opcode: UdldOpcode,
        flags: UdldFlags,
        local: UdldIdentity,
        device_name: &[u8],
        echo_peer: Option<UdldIdentity>,
        message_interval: NonZeroU8,
        timeout_interval: Option<NonZeroU8>,
        initial_sequence: NonZeroU32,
        repetitions: NonZeroU8,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, UdldError> {
        if !wire::valid_text(device_name) {
            return Err(UdldError::InvalidIdentity);
        }
        if echo_peer.as_ref() == Some(&local) {
            return Err(UdldError::IdenticalIdentity);
        }
        if message_interval.get() > 90 || timeout_interval.is_some_and(|value| value.get() > 90) {
            return Err(UdldError::InvalidProtocolInterval);
        }
        validate_schedule(repetitions, initial_sequence, interval, limits)?;
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(usize::from(repetitions.get()))
            .map_err(|_| UdldError::LengthOverflow)?;
        let (first, seq_offset, pdu_len) = wire::encode_first(
            source_mac,
            opcode,
            flags,
            &local,
            device_name,
            echo_peer.as_ref(),
            message_interval,
            timeout_interval,
            initial_sequence,
        )?;
        frames.push(first);
        for index in 1..repetitions.get() {
            let sequence = NonZeroU32::new(initial_sequence.get() + u32::from(index))
                .ok_or(UdldError::InvalidSchedule)?;
            let mut next = frames.first().ok_or(UdldError::LengthOverflow)?.clone();
            wire::patch_sequence_and_checksum(&mut next, seq_offset, pdu_len, sequence)?;
            frames.push(next);
        }
        Ok(Self {
            source_mac,
            opcode,
            flags,
            local,
            device_name: device_name.to_vec(),
            echo_peer,
            message_interval,
            timeout_interval,
            initial_sequence,
            repetitions,
            interval,
            limits,
            frames,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }
    /// Return the message opcode
    #[must_use]
    pub const fn opcode(&self) -> UdldOpcode {
        self.opcode
    }
    /// Return the defined flag bitmap
    #[must_use]
    pub const fn flags(&self) -> UdldFlags {
        self.flags
    }
    /// Borrow the assessed local identity
    #[must_use]
    pub const fn local_identity(&self) -> &UdldIdentity {
        &self.local
    }
    /// Borrow the optional echoed neighbor
    #[must_use]
    pub const fn echo_peer(&self) -> Option<&UdldIdentity> {
        self.echo_peer.as_ref()
    }
    /// Borrow the configured device name
    #[must_use]
    pub fn device_name(&self) -> &[u8] {
        &self.device_name
    }
    /// Return the advertised message interval
    #[must_use]
    pub const fn message_interval(&self) -> NonZeroU8 {
        self.message_interval
    }
    /// Return the optional advertised timeout
    #[must_use]
    pub const fn timeout_interval(&self) -> Option<NonZeroU8> {
        self.timeout_interval
    }
    /// Return the first sequence number
    #[must_use]
    pub const fn initial_sequence(&self) -> NonZeroU32 {
        self.initial_sequence
    }
    /// Return the finite send count
    #[must_use]
    pub const fn repetitions(&self) -> NonZeroU8 {
        self.repetitions
    }
    /// Return the finite inter-frame interval
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }
    /// Return admitted operation limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
    /// Borrow the first exact frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        self.frames.first().map_or(&[], Vec::as_slice)
    }
    /// Borrow every precomputed sequence frame
    #[must_use]
    pub fn frames(&self) -> &[Vec<u8>] {
        &self.frames
    }
    /// Return the independently precomputed frame for one send attempt
    #[must_use]
    pub fn expected_frame(&self, attempt: u32) -> Option<&[u8]> {
        self.frames
            .get(usize::try_from(attempt).ok()?)
            .map(Vec::as_slice)
    }

    /// Run the finite assessment
    ///
    /// # Errors
    /// Returns allocation, deadline, I/O, or capture-budget failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<UdldReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared deadline that cannot extend the admitted timeout
    ///
    /// # Errors
    /// Returns allocation, deadline, I/O, or capture-budget failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<UdldReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames.iter().map(Vec::as_slice),
            self.interval,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| match wire::decode(frame.bytes(), self.source_mac) {
                Some(claim)
                    if claim.identity != self.local
                        && claim.echo_identity.as_ref() == Some(&self.local) =>
                {
                    CollectAction::Retain(UdldObservation { frame, claim })
                }
                _ => CollectAction::Unmatched,
            },
        )?;
        Ok(UdldReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

fn validate_schedule(
    repetitions: NonZeroU8,
    initial_sequence: NonZeroU32,
    interval: Duration,
    limits: Limits,
) -> Result<(), UdldError> {
    if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval)
        || !interval.subsec_nanos().is_multiple_of(1_000_000)
    {
        return Err(UdldError::InvalidSendInterval);
    }
    if repetitions.get() > UDLD_MAX_SENDS
        || initial_sequence
            .get()
            .checked_add(u32::from(repetitions.get().saturating_sub(1)))
            .is_none()
        || interval
            .checked_mul(u32::from(repetitions.get().saturating_sub(1)))
            .is_none_or(|required| required >= limits.timeout())
    {
        return Err(UdldError::InvalidSchedule);
    }
    Ok(())
}
