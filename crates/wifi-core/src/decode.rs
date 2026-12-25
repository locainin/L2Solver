use crate::{
    ControlSubtype, DataSubtype, DecodeError, FrameControl, FrameKind, ManagementSubtype,
    WifiFrame,
    model::HeaderFields,
    wire::{self, WireReadError},
};

const FRAME_CONTROL_LENGTH: usize = 2;
const MANAGEMENT_HEADER_LENGTH: usize = 24;
const DATA_HEADER_LENGTH: usize = 24;

/// Decode one raw IEEE 802.11 MAC frame without allocating
///
/// # Errors
///
/// Returns [`DecodeError`] when the frame is truncated, has an unsupported
/// protocol version, or contains a header layout that cannot be represented
pub fn decode(input: &[u8]) -> Result<WifiFrame<'_>, DecodeError> {
    decode_inner(input, false)
}

/// Decode one raw IEEE 802.11 MAC frame whose radiotap envelope set `DATAPAD`
///
/// Strips 32-bit header-to-payload alignment padding inserted between a
/// non-4-byte-aligned MAC header (such as 26-byte `QoS` Data or 30-byte WDS
/// Data) and its frame body
///
/// # Errors
///
/// Returns [`DecodeError`] when the frame is truncated, has an unsupported
/// protocol version, or contains a header layout that cannot be represented
pub fn decode_with_datapad(input: &[u8]) -> Result<WifiFrame<'_>, DecodeError> {
    decode_inner(input, true)
}

fn decode_inner(input: &[u8], datapad: bool) -> Result<WifiFrame<'_>, DecodeError> {
    // Frame control is little-endian on the captured wire
    let raw = map_err(wire::read_u16_le(input, 0), "frame control")?;
    let version =
        u8::try_from(raw & 0x0003).map_err(|_| DecodeError::InvalidLayout("protocol version"))?;
    if version != 0 {
        return Err(DecodeError::UnsupportedVersion(version));
    }

    let type_bits =
        u8::try_from((raw >> 2) & 0x0003).map_err(|_| DecodeError::InvalidLayout("frame type"))?;
    let subtype = u8::try_from((raw >> 4) & 0x000f)
        .map_err(|_| DecodeError::InvalidLayout("frame subtype"))?;
    let kind = frame_kind(type_bits, subtype);
    let control = FrameControl::new(raw, kind);

    // Each frame class owns its real header-width rules
    match kind {
        FrameKind::Management(_) => decode_management(input, control),
        FrameKind::Control(control_subtype) => decode_control(input, control, control_subtype),
        FrameKind::Data(data_subtype) => decode_data(input, control, data_subtype, datapad),
        FrameKind::Extension(_) => decode_extension(input, control),
    }
}

const fn frame_kind(type_bits: u8, subtype: u8) -> FrameKind {
    match type_bits {
        0 => FrameKind::Management(ManagementSubtype::from_wire(subtype)),
        1 => FrameKind::Control(ControlSubtype::from_wire(subtype)),
        2 => FrameKind::Data(DataSubtype::from_wire_nibble(subtype)),
        _ => FrameKind::Extension(subtype),
    }
}

fn decode_management(input: &[u8], control: FrameControl) -> Result<WifiFrame<'_>, DecodeError> {
    let mut header_length = MANAGEMENT_HEADER_LENGTH;
    let mut fields = three_address_fields(input)?;

    // Ordered management frames may carry an HT control field (24 + 4 = 28, already 4B-aligned)
    if control.order() {
        fields.ht_control = Some(map_err(
            wire::read_u32_le(input, header_length),
            "HT control",
        )?);
        header_length += 4;
    }
    let body = map_err(wire::tail(input, header_length), "management header")?;
    Ok(WifiFrame::new(input, body, control, fields))
}

fn decode_control(
    input: &[u8],
    control: FrameControl,
    subtype: ControlSubtype,
) -> Result<WifiFrame<'_>, DecodeError> {
    // Control subtypes differ in MAC header width and minimum control body size:
    // BlockAckRequest (16B MAC + >=4B BAR) and BlockAck (16B MAC + >=6B Multi-STA BA)
    let (header_length, minimum_length) = match subtype {
        ControlSubtype::PsPoll
        | ControlSubtype::Rts
        | ControlSubtype::CfEnd
        | ControlSubtype::CfEndCfAck => (16, 16),
        ControlSubtype::Cts | ControlSubtype::Ack | ControlSubtype::Other(_) => (10, 10),
        ControlSubtype::BlockAckRequest => (16, 20),
        ControlSubtype::BlockAck => (16, 22),
    };
    map_err(wire::require(input, minimum_length), "control header")?;

    let receiver = Some(map_err(wire::read_mac(input, 4), "control receiver")?);
    // Short ACK and CTS forms carry no transmitter address
    let transmitter = match subtype {
        ControlSubtype::PsPoll
        | ControlSubtype::Rts
        | ControlSubtype::BlockAckRequest
        | ControlSubtype::BlockAck
        | ControlSubtype::CfEnd
        | ControlSubtype::CfEndCfAck => {
            Some(map_err(wire::read_mac(input, 10), "control transmitter")?)
        }
        ControlSubtype::Cts | ControlSubtype::Ack | ControlSubtype::Other(_) => None,
    };
    let fields = HeaderFields {
        receiver,
        transmitter,
        ..HeaderFields::default()
    };
    let body = map_err(wire::tail(input, header_length), "control header")?;
    Ok(WifiFrame::new(input, body, control, fields))
}

fn decode_data(
    input: &[u8],
    control: FrameControl,
    subtype: DataSubtype,
    datapad: bool,
) -> Result<WifiFrame<'_>, DecodeError> {
    let mut fields = three_address_fields(input)?;
    let mut header_length = DATA_HEADER_LENGTH;

    // Wireless distribution links add a fourth address only in both-DS mode
    if control.to_ds() && control.from_ds() {
        fields.address4 = Some(map_err(
            wire::read_mac(input, header_length),
            "fourth address",
        )?);
        header_length += 6;
    }
    // QoS data extends the header before the body begins
    if subtype.has_qos() {
        fields.qos_control = Some(map_err(
            wire::read_u16_le(input, header_length),
            "QoS control",
        )?);
        header_length += 2;
    }
    // Ordered QoS frames place HT control after QoS control
    if subtype.has_qos() && control.order() {
        fields.ht_control = Some(map_err(
            wire::read_u32_le(input, header_length),
            "HT control",
        )?);
        header_length += 4;
    }
    // Radiotap DATAPAD aligns payload start to a 32-bit boundary after non-4B-aligned headers;
    // header-only Null data frames carry no payload to pad
    if datapad && input.len() > header_length {
        let remainder = header_length % 4;
        if remainder != 0 {
            header_length += 4 - remainder;
        }
    }

    let body = map_err(wire::tail(input, header_length), "data header")?;
    Ok(WifiFrame::new(input, body, control, fields))
}

fn decode_extension(input: &[u8], control: FrameControl) -> Result<WifiFrame<'_>, DecodeError> {
    // Extension bodies stay opaque until a bounded subtype codec exists
    let body = map_err(wire::tail(input, 4), "extension header")?;
    Ok(WifiFrame::new(
        input,
        body,
        control,
        HeaderFields::default(),
    ))
}

fn three_address_fields(input: &[u8]) -> Result<HeaderFields, DecodeError> {
    // One length check protects every fixed three-address field below
    map_err(
        wire::require(input, MANAGEMENT_HEADER_LENGTH),
        "three-address header",
    )?;
    Ok(HeaderFields {
        receiver: Some(map_err(wire::read_mac(input, 4), "receiver address")?),
        transmitter: Some(map_err(wire::read_mac(input, 10), "transmitter address")?),
        address3: Some(map_err(wire::read_mac(input, 16), "third address")?),
        sequence_control: Some(map_err(wire::read_u16_le(input, 22), "sequence control")?),
        ..HeaderFields::default()
    })
}

fn map_err<T>(result: Result<T, WireReadError>, context: &'static str) -> Result<T, DecodeError> {
    match result {
        Ok(value) => Ok(value),
        Err(WireReadError::Truncated { needed, available }) => {
            Err(DecodeError::truncated(context, needed, available))
        }
        Err(WireReadError::Overflow) => Err(DecodeError::InvalidLayout(context)),
    }
}

const _: () = assert!(FRAME_CONTROL_LENGTH == 2);
