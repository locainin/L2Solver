//! RFC 5171 UDLD frame encoding, decoding, and checksum validation

use std::num::{NonZeroU8, NonZeroU32};

use l2_onpath::MacAddress;

use crate::{
    cisco_snap::{self, CISCO_MULTICAST, Candidate, push_tlv_u16},
    wire::is_printable_ascii,
};

use super::{UdldClaim, UdldError, UdldFlags, UdldIdentity, UdldOpcode};

const SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x01, 0x11];
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4;
const MAX_PDU_LEN: usize = 512;
const MAX_ID_LEN: usize = 64;
const MAX_TLVS: usize = 16;
const ETHERNET_HEADER_LEN: usize = 14;
const PDU_OFFSET: usize = ETHERNET_HEADER_LEN + SNAP.len();

const DEVICE_ID: u16 = 1;
const PORT_ID: u16 = 2;
const ECHO: u16 = 3;
const MESSAGE_INTERVAL: u16 = 4;
const TIMEOUT_INTERVAL: u16 = 5;
const DEVICE_NAME: u16 = 6;
const SEQUENCE_NUMBER: u16 = 7;

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder keeps each validated UDLD field explicit"
)]
pub(super) fn encode_first(
    source: MacAddress,
    opcode: UdldOpcode,
    flags: UdldFlags,
    local: &UdldIdentity,
    device_name: &[u8],
    echo_peer: Option<&UdldIdentity>,
    message_interval: NonZeroU8,
    timeout_interval: Option<NonZeroU8>,
    sequence: NonZeroU32,
) -> Result<(Vec<u8>, usize, usize), UdldError> {
    let echo_len = 4 + echo_peer.map_or(0, |peer| peer.device.len() + peer.port.len() + 4);
    let pdu_est = HEADER_LEN
        + (4 + local.device.len())
        + (4 + local.port.len())
        + (4 + echo_len)
        + 5
        + usize::from(timeout_interval.is_some()) * 5
        + (4 + device_name.len())
        + 8;
    let mut frame = Vec::with_capacity((PDU_OFFSET + pdu_est).max(60));
    frame.extend_from_slice(&CISCO_MULTICAST);
    frame.extend_from_slice(&source.bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&SNAP);
    frame.extend_from_slice(&[(VERSION << 5) | opcode as u8, flags.raw(), 0, 0]);
    push_tlv(&mut frame, DEVICE_ID, local.device())?;
    push_tlv(&mut frame, PORT_ID, local.port())?;
    // Write ECHO TLV header + body inline to avoid intermediate allocation
    let echo_tlv_len = u16::try_from(4 + echo_len).map_err(|_| UdldError::LengthOverflow)?;
    frame.extend_from_slice(&ECHO.to_be_bytes());
    frame.extend_from_slice(&echo_tlv_len.to_be_bytes());
    frame.extend_from_slice(&u32::from(echo_peer.is_some()).to_be_bytes());
    if let Some(peer) = echo_peer {
        push_echo_id(&mut frame, peer.device())?;
        push_echo_id(&mut frame, peer.port())?;
    }
    push_tlv(&mut frame, MESSAGE_INTERVAL, &[message_interval.get()])?;
    if let Some(timeout) = timeout_interval {
        push_tlv(&mut frame, TIMEOUT_INTERVAL, &[timeout.get()])?;
    }
    push_tlv(&mut frame, DEVICE_NAME, device_name)?;
    let seq_offset = frame.len() + 4;
    push_tlv(&mut frame, SEQUENCE_NUMBER, &sequence.get().to_be_bytes())?;
    let pdu_len = frame.len() - PDU_OFFSET;
    if pdu_len > MAX_PDU_LEN {
        return Err(UdldError::LengthOverflow);
    }
    let declared = u16::try_from(SNAP.len() + pdu_len).map_err(|_| UdldError::LengthOverflow)?;
    frame
        .get_mut(12..14)
        .ok_or(UdldError::LengthOverflow)?
        .copy_from_slice(&declared.to_be_bytes());
    let pdu = frame
        .get(PDU_OFFSET..PDU_OFFSET + pdu_len)
        .ok_or(UdldError::LengthOverflow)?;
    let sum = checksum(pdu);
    frame
        .get_mut(PDU_OFFSET + 2..PDU_OFFSET + 4)
        .ok_or(UdldError::LengthOverflow)?
        .copy_from_slice(&sum.to_be_bytes());
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    Ok((frame, seq_offset, pdu_len))
}

pub(super) fn patch_sequence_and_checksum(
    frame: &mut [u8],
    seq_offset: usize,
    pdu_len: usize,
    sequence: NonZeroU32,
) -> Result<(), UdldError> {
    frame
        .get_mut(seq_offset..seq_offset + 4)
        .ok_or(UdldError::LengthOverflow)?
        .copy_from_slice(&sequence.get().to_be_bytes());
    frame
        .get_mut(PDU_OFFSET + 2..PDU_OFFSET + 4)
        .ok_or(UdldError::LengthOverflow)?
        .copy_from_slice(&[0, 0]);
    let pdu = frame
        .get(PDU_OFFSET..PDU_OFFSET + pdu_len)
        .ok_or(UdldError::LengthOverflow)?;
    let sum = checksum(pdu);
    frame
        .get_mut(PDU_OFFSET + 2..PDU_OFFSET + 4)
        .ok_or(UdldError::LengthOverflow)?
        .copy_from_slice(&sum.to_be_bytes());
    Ok(())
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

pub(super) fn decode(frame: &[u8], local_source: MacAddress) -> Option<UdldClaim> {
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
    let mut device: Option<&[u8]> = None;
    let mut port: Option<&[u8]> = None;
    let mut echo_identity: Option<(&[u8], &[u8])> = None;
    let mut saw_echo = false;
    let mut message_interval = None;
    let mut timeout_interval = None;
    let mut device_name: Option<&[u8]> = None;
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
            DEVICE_ID if device.is_none() && valid_text(value) => device = Some(value),
            PORT_ID if port.is_none() && valid_text(value) => port = Some(value),
            ECHO if !saw_echo => {
                echo_identity = match parse_echo(value)? {
                    EchoSlice::Empty => None,
                    EchoSlice::Peer(device, port) => Some((device, port)),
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
                device_name = Some(value);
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
    let (device, port, message_interval, device_name) =
        (device?, port?, message_interval?, device_name?);
    let echo_identity = echo_identity.map(|(dev, prt)| UdldIdentity {
        device: dev.to_vec(),
        port: prt.to_vec(),
    });
    Some(DecodedFields {
        device: device.to_vec(),
        port: port.to_vec(),
        echo_identity,
        message_interval,
        timeout_interval,
        device_name: device_name.to_vec(),
        sequence,
    })
}

enum EchoSlice<'a> {
    Empty,
    Peer(&'a [u8], &'a [u8]),
}

fn parse_echo(input: &[u8]) -> Option<EchoSlice<'_>> {
    let count = u32::from_be_bytes(input.get(..4)?.try_into().ok()?);
    match count {
        0 if input.len() == 4 => Some(EchoSlice::Empty),
        1 => {
            let (device, rest) = take_echo_id(input.get(4..)?)?;
            let (port, rest) = take_echo_id(rest)?;
            rest.is_empty().then_some(EchoSlice::Peer(device, port))
        }
        // Modern Cisco guidance treats multiple device IDs as an ambiguous,
        // potentially port-disabling condition, so the assessment rejects them
        _ => None,
    }
}

fn take_echo_id(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = usize::from(u16::from_be_bytes(input.get(..2)?.try_into().ok()?));
    let value = input.get(2..2 + length)?;
    valid_text(value).then_some((value, input.get(2 + length..)?))
}

pub(super) fn valid_text(value: &[u8]) -> bool {
    is_printable_ascii(value, 1, MAX_ID_LEN)
}

// RFC 5171 uses the low-order half of the final word for an odd trailing byte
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
