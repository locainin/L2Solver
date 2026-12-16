//! Bounded RFC 5171 Cisco UDLD probe and echo assessment

use std::{
    fmt,
    num::{NonZeroU8, NonZeroU32},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_capture::CapturedFrame;
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    cisco_snap::{self, CISCO_MULTICAST, Candidate, push_tlv_u16},
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
    wire::is_printable_ascii,
};

const SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x01, 0x11];
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4;
const MAX_PDU_LEN: usize = 512;
const MAX_ID_LEN: usize = 64;
const MAX_TLVS: usize = 16;
const MIN_INTERVAL: Duration = Duration::from_millis(100);
const MAX_INTERVAL: Duration = Duration::from_secs(1);

const DEVICE_ID: u16 = 1;
const PORT_ID: u16 = 2;
const ECHO: u16 = 3;
const MESSAGE_INTERVAL: u16 = 4;
const TIMEOUT_INTERVAL: u16 = 5;
const DEVICE_NAME: u16 = 6;
const SEQUENCE_NUMBER: u16 = 7;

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

/// UDLD message opcode admitted by the active assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum UdldOpcode {
    /// Periodic identity advertisement
    Probe = 1,
    /// Identity advertisement responding to a learned neighbor
    Echo = 2,
}

impl UdldOpcode {
    const fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Probe),
            2 => Some(Self::Echo),
            _ => None,
        }
    }
}

/// The two RFC 5171 UDLD flags
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdldFlags(u8);

impl UdldFlags {
    /// Construct the recommended-timeout and resynchronization flags
    #[must_use]
    pub const fn new(recommended_timeout: bool, resynchronize: bool) -> Self {
        Self((recommended_timeout as u8) | ((resynchronize as u8) << 1))
    }

    /// Return the complete defined flag bitmap
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// One bounded UDLD device and physical-port identity pair
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdldIdentity {
    device: Vec<u8>,
    port: Vec<u8>,
}

impl UdldIdentity {
    /// Construct one RFC 5171 identity pair
    ///
    /// # Errors
    /// Rejects empty, oversized, or non-printable identifiers
    pub fn new(device: &[u8], port: &[u8]) -> Result<Self, UdldError> {
        if !valid_text(device) || !valid_text(port) {
            return Err(UdldError::InvalidIdentity);
        }
        Ok(Self {
            device: device.to_vec(),
            port: port.to_vec(),
        })
    }

    /// Borrow the device identifier
    #[must_use]
    pub fn device(&self) -> &[u8] {
        &self.device
    }

    /// Borrow the physical-port identifier
    #[must_use]
    pub fn port(&self) -> &[u8] {
        &self.port
    }
}

/// One strict, checksummed UDLD peer claim
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdldClaim {
    source: MacAddress,
    opcode: UdldOpcode,
    flags: UdldFlags,
    identity: UdldIdentity,
    echo_identity: Option<UdldIdentity>,
    message_interval: NonZeroU8,
    timeout_interval: Option<NonZeroU8>,
    device_name: Vec<u8>,
    sequence: Option<NonZeroU32>,
}

impl UdldClaim {
    /// Return the captured Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source
    }
    /// Return the claimed message class
    #[must_use]
    pub const fn opcode(&self) -> UdldOpcode {
        self.opcode
    }
    /// Return the two defined flag bits
    #[must_use]
    pub const fn flags(&self) -> UdldFlags {
        self.flags
    }
    /// Borrow the peer's own device and port identity
    #[must_use]
    pub const fn identity(&self) -> &UdldIdentity {
        &self.identity
    }
    /// Borrow the optional single echoed neighbor identity
    #[must_use]
    pub const fn echo_identity(&self) -> Option<&UdldIdentity> {
        self.echo_identity.as_ref()
    }
    /// Return the advertised message interval
    #[must_use]
    pub const fn message_interval(&self) -> NonZeroU8 {
        self.message_interval
    }
    /// Return the optional detection timeout
    #[must_use]
    pub const fn timeout_interval(&self) -> Option<NonZeroU8> {
        self.timeout_interval
    }
    /// Borrow the printable device name
    #[must_use]
    pub fn device_name(&self) -> &[u8] {
        &self.device_name
    }
    /// Return the optional nonzero sequence number
    #[must_use]
    pub const fn sequence(&self) -> Option<NonZeroU32> {
        self.sequence
    }
}

/// One captured peer-correlated UDLD claim
pub struct UdldObservation {
    frame: CapturedFrame,
    claim: UdldClaim,
}

impl fmt::Debug for UdldObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("UdldObservation")
            .field("claim", &self.claim)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl UdldObservation {
    /// Borrow the decoded peer claim
    #[must_use]
    pub const fn claim(&self) -> &UdldClaim {
        &self.claim
    }
    /// Borrow the original captured frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded UDLD assessment result
#[derive(Debug)]
pub struct UdldReport {
    observations: Vec<UdldObservation>,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl UdldReport {
    /// Borrow peer claims that echoed the exact assessed local identity
    #[must_use]
    pub fn observations(&self) -> &[UdldObservation] {
        &self.observations
    }
    /// Return candidates that failed strict parsing or exact echo correlation
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }
    /// Borrow bounded transport and receive accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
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
        if !valid_text(device_name) {
            return Err(UdldError::InvalidIdentity);
        }
        if echo_peer.as_ref() == Some(&local) {
            return Err(UdldError::IdenticalIdentity);
        }
        if message_interval.get() > 90 || timeout_interval.is_some_and(|value| value.get() > 90) {
            return Err(UdldError::InvalidProtocolInterval);
        }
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
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(usize::from(repetitions.get()))
            .map_err(|_| UdldError::LengthOverflow)?;
        for index in 0..repetitions.get() {
            let sequence = NonZeroU32::new(initial_sequence.get() + u32::from(index))
                .ok_or(UdldError::InvalidSchedule)?;
            frames.push(encode(
                source_mac,
                opcode,
                flags,
                &local,
                device_name,
                echo_peer.as_ref(),
                message_interval,
                timeout_interval,
                sequence,
            )?);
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
            |frame, _| match decode(frame.bytes(), self.source_mac) {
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

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder keeps each validated UDLD field explicit"
)]
fn encode(
    source: MacAddress,
    opcode: UdldOpcode,
    flags: UdldFlags,
    local: &UdldIdentity,
    device_name: &[u8],
    echo_peer: Option<&UdldIdentity>,
    message_interval: NonZeroU8,
    timeout_interval: Option<NonZeroU8>,
    sequence: NonZeroU32,
) -> Result<Vec<u8>, UdldError> {
    let mut pdu = Vec::with_capacity(128);
    pdu.extend_from_slice(&[(VERSION << 5) | opcode as u8, flags.raw(), 0, 0]);
    push_tlv(&mut pdu, DEVICE_ID, local.device())?;
    push_tlv(&mut pdu, PORT_ID, local.port())?;
    let mut echo =
        Vec::with_capacity(4 + echo_peer.map_or(0, |peer| peer.device.len() + peer.port.len() + 4));
    echo.extend_from_slice(&u32::from(echo_peer.is_some()).to_be_bytes());
    if let Some(peer) = echo_peer {
        push_echo_id(&mut echo, peer.device())?;
        push_echo_id(&mut echo, peer.port())?;
    }
    push_tlv(&mut pdu, ECHO, &echo)?;
    push_tlv(&mut pdu, MESSAGE_INTERVAL, &[message_interval.get()])?;
    if let Some(timeout) = timeout_interval {
        push_tlv(&mut pdu, TIMEOUT_INTERVAL, &[timeout.get()])?;
    }
    push_tlv(&mut pdu, DEVICE_NAME, device_name)?;
    push_tlv(&mut pdu, SEQUENCE_NUMBER, &sequence.get().to_be_bytes())?;
    if pdu.len() > MAX_PDU_LEN {
        return Err(UdldError::LengthOverflow);
    }
    let checksum = checksum(&pdu);
    pdu.get_mut(2..4)
        .ok_or(UdldError::LengthOverflow)?
        .copy_from_slice(&checksum.to_be_bytes());

    let mut payload = Vec::with_capacity(SNAP.len() + pdu.len());
    payload.extend_from_slice(&SNAP);
    payload.extend_from_slice(&pdu);
    let declared = u16::try_from(payload.len()).map_err(|_| UdldError::LengthOverflow)?;
    let ethernet = EthernetFrame {
        destination: CISCO_MULTICAST,
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::Length(declared),
        payload: &payload,
        padding: &[],
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet).map_err(UdldError::Encode)?];
    l2_core::encode(&ethernet, &mut frame).map_err(UdldError::Encode)?;
    Ok(frame)
}

fn push_tlv(output: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), UdldError> {
    if push_tlv_u16(output, kind, value) {
        Ok(())
    } else {
        Err(UdldError::LengthOverflow)
    }
}

fn push_echo_id(output: &mut Vec<u8>, value: &[u8]) -> Result<(), UdldError> {
    let length = u16::try_from(value.len()).map_err(|_| UdldError::LengthOverflow)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn decode(frame: &[u8], local_source: MacAddress) -> Option<UdldClaim> {
    let Candidate::Payload { source, bytes } = cisco_snap::classify(frame, 0x0111)? else {
        return None;
    };
    if source == local_source.bytes()
        || !(HEADER_LEN..=MAX_PDU_LEN).contains(&bytes.len())
        || checksum(bytes) != 0
    {
        return None;
    }
    let source = MacAddress::new(source).ok()?;
    let &[version_opcode, flags, _, _, ..] = bytes else {
        return None;
    };
    if version_opcode >> 5 != VERSION || flags & !0x03 != 0 {
        return None;
    }
    let opcode = UdldOpcode::from_wire(version_opcode & 0x1f)?;
    let flags = UdldFlags(flags);
    let fields = parse_fields(bytes.get(HEADER_LEN..)?)?;
    Some(UdldClaim {
        source,
        opcode,
        flags,
        identity: UdldIdentity {
            device: fields.device,
            port: fields.port,
        },
        echo_identity: fields.echo_identity,
        message_interval: fields.message_interval,
        timeout_interval: fields.timeout_interval,
        device_name: fields.device_name,
        sequence: fields.sequence,
    })
}

struct DecodedFields {
    device: Vec<u8>,
    port: Vec<u8>,
    echo_identity: Option<UdldIdentity>,
    message_interval: NonZeroU8,
    timeout_interval: Option<NonZeroU8>,
    device_name: Vec<u8>,
    sequence: Option<NonZeroU32>,
}

fn parse_fields(mut input: &[u8]) -> Option<DecodedFields> {
    let mut device = None;
    let mut port = None;
    let mut echo_identity = None;
    let mut saw_echo = false;
    let mut message_interval = None;
    let mut timeout_interval = None;
    let mut device_name = None;
    let mut sequence = None;
    let mut tlvs = 0_usize;
    while !input.is_empty() {
        tlvs = tlvs.checked_add(1)?;
        if tlvs > MAX_TLVS {
            return None;
        }
        let kind = u16::from_be_bytes(input.get(..2)?.try_into().ok()?);
        let length = usize::from(u16::from_be_bytes(input.get(2..4)?.try_into().ok()?));
        if length < 4 {
            return None;
        }
        let value = input.get(4..length)?;
        match kind {
            DEVICE_ID if device.is_none() && valid_text(value) => device = Some(value.to_vec()),
            PORT_ID if port.is_none() && valid_text(value) => port = Some(value.to_vec()),
            ECHO if !saw_echo => {
                echo_identity = match parse_echo(value)? {
                    EchoValue::Empty => None,
                    EchoValue::Peer(peer) => Some(peer),
                };
                saw_echo = true;
            }
            MESSAGE_INTERVAL if message_interval.is_none() => {
                let &[value] = value else { return None };
                message_interval = NonZeroU8::new(value).filter(|value| value.get() <= 90);
                message_interval?;
            }
            TIMEOUT_INTERVAL if timeout_interval.is_none() => {
                let &[value] = value else { return None };
                timeout_interval = Some(NonZeroU8::new(value).filter(|value| value.get() <= 90)?);
            }
            DEVICE_NAME if device_name.is_none() && valid_text(value) => {
                device_name = Some(value.to_vec());
            }
            SEQUENCE_NUMBER if sequence.is_none() && value.len() == 4 => {
                sequence = NonZeroU32::new(u32::from_be_bytes(value.try_into().ok()?));
                sequence?;
            }
            kind if kind > SEQUENCE_NUMBER => {}
            _ => return None,
        }
        input = input.get(length..)?;
    }
    if !saw_echo {
        return None;
    }
    Some(DecodedFields {
        device: device?,
        port: port?,
        echo_identity,
        message_interval: message_interval?,
        timeout_interval,
        device_name: device_name?,
        sequence,
    })
}

enum EchoValue {
    Empty,
    Peer(UdldIdentity),
}

fn parse_echo(input: &[u8]) -> Option<EchoValue> {
    let count = u32::from_be_bytes(input.get(..4)?.try_into().ok()?);
    match count {
        0 if input.len() == 4 => Some(EchoValue::Empty),
        1 => {
            let (device, rest) = take_echo_id(input.get(4..)?)?;
            let (port, rest) = take_echo_id(rest)?;
            rest.is_empty()
                .then(|| UdldIdentity::new(device, port).ok())
                .flatten()
                .map(EchoValue::Peer)
        }
        // Modern Cisco guidance treats multiple device IDs as an ambiguous,
        // potentially port-disabling condition, so the assessment rejects them.
        _ => None,
    }
}

fn take_echo_id(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = usize::from(u16::from_be_bytes(input.get(..2)?.try_into().ok()?));
    let value = input.get(2..2 + length)?;
    valid_text(value).then_some((value, input.get(2 + length..)?))
}

fn valid_text(value: &[u8]) -> bool {
    is_printable_ascii(value, 1, MAX_ID_LEN)
}

/// RFC 5171 uses the low-order half of the final word for an odd trailing byte.
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for &[high, low] in chunks {
        sum = sum.saturating_add(u32::from(u16::from_be_bytes([high, low])));
    }
    if let Some(byte) = remainder.first() {
        sum = sum.saturating_add(u32::from(*byte));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}
