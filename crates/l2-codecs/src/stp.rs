//! Bounded passive STP, TCN, and RSTP BPDU decoding

use crate::MAX_FRAME_LEN;
use crate::stp_error::{StpContext, StpError};
use crate::stp_model::{
    BridgeId, PortId, StpBpduType, StpFlags, StpFrame, StpLlcHeader, StpTimers, StpVersion,
};

const LLC_HEADER_LEN: usize = 3;
const BPDU_HEADER_LEN: usize = 4;
const CONFIGURATION_BPDU_LEN: usize = 35;
const RSTP_BPDU_LEN: usize = CONFIGURATION_BPDU_LEN + 1;
const STP_PROTOCOL_IDENTIFIER: u16 = 0;
const LLC_DSAP: u8 = 0x42;
const LLC_SSAP: u8 = 0x42;
const LLC_CONTROL: u8 = 0x03;
const STP_VERSION: u8 = 0;
const RSTP_VERSION: u8 = 2;
const CONFIGURATION_TYPE: u8 = 0;
const TCN_TYPE: u8 = 0x80;
const RSTP_TYPE: u8 = 2;

/// Decode a raw or 802.2 LLC-encapsulated STP/RSTP BPDU
///
/// The decoder accepts either the BPDU beginning with its two-byte protocol
/// identifier or the same bytes preceded by the standard three-byte STP LLC
/// header. Configuration, topology-change, and baseline RSTP layouts are
/// represented. MSTP, PVST extensions, and other version-specific extensions
/// remain explicit unsupported input
///
/// # Errors
///
/// Returns [`StpError`] when fixed fields are truncated, a header value is not
/// supported, or a recognized extension falls outside the implemented layout
pub fn decode_stp(input: &[u8]) -> Result<StpFrame<'_>, StpError> {
    if input.len() > MAX_FRAME_LEN {
        return Err(StpError::FrameTooLong {
            length: input.len(),
            max: MAX_FRAME_LEN,
        });
    }

    let (bpdu, llc) = split_llc(input)?;
    let Some((header, body)) = bpdu.split_first_chunk::<BPDU_HEADER_LEN>() else {
        return Err(StpError::Truncated {
            context: StpContext::CommonHeader,
            needed: BPDU_HEADER_LEN,
            available: bpdu.len(),
        });
    };
    let [high, low, version_id, type_id] = *header;
    let protocol_identifier = u16::from_be_bytes([high, low]);
    if protocol_identifier != STP_PROTOCOL_IDENTIFIER {
        return Err(StpError::InvalidProtocolIdentifier {
            value: protocol_identifier,
        });
    }

    let (version, bpdu_type) = match (version_id, type_id) {
        (STP_VERSION, CONFIGURATION_TYPE) => (StpVersion::Stp, StpBpduType::Configuration),
        (STP_VERSION, TCN_TYPE) => (StpVersion::Stp, StpBpduType::TopologyChange),
        (RSTP_VERSION, RSTP_TYPE) => (StpVersion::Rstp, StpBpduType::Rapid),
        (STP_VERSION | RSTP_VERSION, _) => {
            return Err(StpError::UnsupportedType {
                version: version_id,
                value: type_id,
            });
        }
        _ => return Err(StpError::UnsupportedVersion { value: version_id }),
    };

    // A topology change notification ends after the common header
    let mut frame = StpFrame {
        raw: header,
        wire: input,
        llc,
        protocol_identifier,
        version,
        version_id,
        bpdu_type,
        type_id,
        flags: StpFlags::from_wire(0),
        root: None,
        cost: None,
        bridge: None,
        port: None,
        timers: None,
        version_1_length: None,
        padding: body,
    };
    if bpdu_type != StpBpduType::TopologyChange {
        decode_tree(bpdu, &mut frame)?;
    }
    Ok(frame)
}

fn split_llc(input: &[u8]) -> Result<(&[u8], Option<StpLlcHeader>), StpError> {
    if input.first().copied() != Some(LLC_DSAP) {
        return Ok((input, None));
    }

    let Some((header, bpdu)) = input.split_first_chunk::<LLC_HEADER_LEN>() else {
        return Err(StpError::Truncated {
            context: StpContext::LlcHeader,
            needed: LLC_HEADER_LEN,
            available: input.len(),
        });
    };
    let [dsap, ssap, control] = *header;
    if ssap != LLC_SSAP || control != LLC_CONTROL {
        return Err(StpError::InvalidLlc {
            dsap,
            ssap,
            control,
        });
    }
    Ok((
        bpdu,
        Some(StpLlcHeader {
            dsap,
            ssap,
            control,
        }),
    ))
}

fn decode_tree<'input>(bpdu: &'input [u8], frame: &mut StpFrame<'input>) -> Result<(), StpError> {
    // Read in wire order so a short frame reports the first missing field
    let [flags] = field(bpdu, 4)?;
    frame.flags = StpFlags::from_wire(flags);
    frame.root = Some(read_bridge_id(bpdu, 5)?);
    frame.cost = Some(u32::from_be_bytes(field(bpdu, 13)?));
    frame.bridge = Some(read_bridge_id(bpdu, 17)?);
    frame.port = Some(PortId::from_wire(u16::from_be_bytes(field(bpdu, 25)?)));
    frame.timers = Some(StpTimers {
        message_age: u16::from_be_bytes(field(bpdu, 27)?),
        max_age: u16::from_be_bytes(field(bpdu, 29)?),
        hello_time: u16::from_be_bytes(field(bpdu, 31)?),
        forward_delay: u16::from_be_bytes(field(bpdu, 33)?),
    });

    // The RSTP length byte is required even when no extension follows
    let length = if frame.version == StpVersion::Rstp {
        let [length] = field(bpdu, CONFIGURATION_BPDU_LEN)?;
        if length != 0 {
            return Err(StpError::UnsupportedExtension {
                version: frame.version_id,
                length,
            });
        }
        frame.version_1_length = Some(length);
        RSTP_BPDU_LEN
    } else {
        CONFIGURATION_BPDU_LEN
    };

    // The forward delay or RSTP length read already covered the last required byte
    (frame.raw, frame.padding) = bpdu.split_at(length);
    Ok(())
}

fn read_bridge_id(bpdu: &[u8], offset: usize) -> Result<BridgeId, StpError> {
    let [p0, p1, m0, m1, m2, m3, m4, m5] = field(bpdu, offset)?;
    Ok(BridgeId::from_wire(
        u16::from_be_bytes([p0, p1]),
        [m0, m1, m2, m3, m4, m5],
    ))
}

fn field<const N: usize>(bpdu: &[u8], offset: usize) -> Result<[u8; N], StpError> {
    // Offsets and widths come from the fixed BPDU layout
    bpdu.get(offset..)
        .and_then(<[u8]>::first_chunk::<N>)
        .copied()
        .ok_or(StpError::Truncated {
            context: StpContext::ConfigurationBody,
            needed: offset + N,
            available: bpdu.len(),
        })
}
