//! Bidirectional HSRP v1/v2 and VRRP v2/v3 frame models, mutation, and encoding

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::IpFamily;
use crate::checksum::{VrrpChecksumScope, vrrp_v2_checksum, vrrp_v3_checksum};
use crate::first_hop::{FirstHopError, decode_hsrp_v1, decode_hsrp_v2, decode_vrrp};

/// Fixed wire size of an `HSRPv1` message
pub const HSRP_V1_LEN: usize = 20;
/// Fixed wire size of an `HSRPv2` Group State TLV
pub const HSRP_V2_LEN: usize = 42;
/// Fixed wire size of a VRRP header before the address list
pub const VRRP_HEADER_LEN: usize = 8;
const VRRP_V2_AUTH_TAIL_LEN: usize = 8;
const VRRP_MAX_ADDRESSES: usize = 255;

/// Errors returned by canonical HSRP and VRRP encoding
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstHopEncodeError {
    /// A protocol field has an unsupported version or out-of-range value
    InvalidField,
    /// An address family does not match the protocol version or checksum scope
    FamilyMismatch,
    /// A VRRP frame has zero or more than 255 addresses
    InvalidAddressCount { count: usize },
    /// The caller output slice is smaller than the encoded frame
    BufferTooShort { needed: usize, available: usize },
}

impl fmt::Display for FirstHopEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField => f.write_str("invalid first-hop protocol field value"),
            Self::FamilyMismatch => f.write_str("first-hop address family mismatch"),
            Self::InvalidAddressCount { count } => {
                write!(f, "invalid VRRP address count {count}")
            }
            Self::BufferTooShort { needed, available } => {
                write!(
                    f,
                    "first-hop output buffer is too short: need {needed} bytes, have {available}"
                )
            }
        }
    }
}

impl std::error::Error for FirstHopEncodeError {}

/// Full `HSRPv1` fixed-header model without retained authentication bytes
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HsrpV1Frame {
    pub opcode: u8,
    pub state: u8,
    pub hello_time: u8,
    pub hold_time: u8,
    pub priority: u8,
    pub group: u8,
    pub virtual_ip: Ipv4Addr,
}

impl HsrpV1Frame {
    /// Update the `HSRPv1` opcode (`0` Hello, `1` Coup, `2` Resign)
    pub const fn set_opcode(&mut self, opcode: u8) {
        self.opcode = opcode;
    }

    /// Update the `HSRPv1` state wire value
    pub const fn set_state(&mut self, state: u8) {
        self.state = state;
    }

    /// Update hello and hold timers in seconds
    pub const fn set_timers(&mut self, hello_time: u8, hold_time: u8) {
        self.hello_time = hello_time;
        self.hold_time = hold_time;
    }

    /// Update the advertised priority
    pub const fn set_priority(&mut self, priority: u8) {
        self.priority = priority;
    }

    /// Update the 8-bit group number
    pub const fn set_group(&mut self, group: u8) {
        self.group = group;
    }

    /// Update the virtual IPv4 address
    pub const fn set_virtual_ip(&mut self, virtual_ip: Ipv4Addr) {
        self.virtual_ip = virtual_ip;
    }
}

/// Full `HSRPv2` Group State TLV model
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HsrpV2Frame {
    pub opcode: u8,
    pub state: u8,
    pub family: IpFamily,
    pub group: u16,
    pub identifier: [u8; 6],
    pub priority: u32,
    pub hello_ms: u32,
    pub hold_ms: u32,
    pub virtual_ip: IpAddr,
}

impl HsrpV2Frame {
    /// Update the `HSRPv2` opcode (`0..=2`)
    pub const fn set_opcode(&mut self, opcode: u8) {
        self.opcode = opcode;
    }

    /// Update the `HSRPv2` state (`0..=6`)
    pub const fn set_state(&mut self, state: u8) {
        self.state = state;
    }

    /// Update the 12-bit group number (`0..=4095`)
    pub const fn set_group(&mut self, group: u16) {
        self.group = group;
    }

    /// Update the 6-byte sender identifier
    pub const fn set_identifier(&mut self, identifier: [u8; 6]) {
        self.identifier = identifier;
    }

    /// Update the 32-bit priority
    pub const fn set_priority(&mut self, priority: u32) {
        self.priority = priority;
    }

    /// Update hello and hold timers in milliseconds
    pub const fn set_timers_ms(&mut self, hello_ms: u32, hold_ms: u32) {
        self.hello_ms = hello_ms;
        self.hold_ms = hold_ms;
    }

    /// Update the virtual IP address and keep `family` aligned
    pub const fn set_virtual_ip(&mut self, virtual_ip: IpAddr) {
        self.family = match virtual_ip {
            IpAddr::V4(_) => IpFamily::V4,
            IpAddr::V6(_) => IpFamily::V6,
        };
        self.virtual_ip = virtual_ip;
    }
}

/// Full `VRRPv2` or `VRRPv3` advertisement model
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VrrpFrame {
    pub version: u8,
    pub virtual_router_id: u8,
    pub priority: u8,
    pub max_adver_int: u16,
    pub addresses: Vec<IpAddr>,
}

impl VrrpFrame {
    /// Update the virtual router identifier
    pub const fn set_virtual_router_id(&mut self, virtual_router_id: u8) {
        self.virtual_router_id = virtual_router_id;
    }

    /// Update the advertised priority
    pub const fn set_priority(&mut self, priority: u8) {
        self.priority = priority;
    }

    /// Update the advertisement interval (seconds in v2, centiseconds in v3)
    pub const fn set_max_adver_int(&mut self, max_adver_int: u16) {
        self.max_adver_int = max_adver_int;
    }

    /// Replace the virtual IP address list
    pub fn set_addresses(&mut self, addresses: Vec<IpAddr>) {
        self.addresses = addresses;
    }

    /// Append one virtual IP address
    pub fn add_address(&mut self, address: IpAddr) {
        self.addresses.push(address);
    }

    /// Remove all occurrences of one virtual IP address and report whether any were removed
    pub fn remove_address(&mut self, address: IpAddr) -> bool {
        let before = self.addresses.len();
        self.addresses.retain(|item| *item != address);
        self.addresses.len() != before
    }
}

/// Decode a complete `HSRPv1` fixed header without retaining authentication octets
///
/// # Errors
/// Returns [`FirstHopError`] when the fixed header is truncated, unsupported, or malformed
pub const fn decode_hsrp_v1_frame(payload: &[u8]) -> Result<HsrpV1Frame, FirstHopError> {
    let header = match decode_hsrp_v1(payload) {
        Ok(header) => header,
        Err(error) => return Err(error),
    };
    let Some(fixed) = payload.first_chunk::<HSRP_V1_LEN>() else {
        return Err(FirstHopError::Truncated);
    };
    let [
        _,
        _,
        _,
        hello_time,
        hold_time,
        priority,
        group,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        a,
        b,
        c,
        d,
    ] = *fixed;
    Ok(HsrpV1Frame {
        opcode: header.opcode,
        state: header.state,
        hello_time,
        hold_time,
        priority,
        group,
        virtual_ip: Ipv4Addr::new(a, b, c, d),
    })
}

/// Encode an `HSRPv1` fixed header into `destination`
///
/// # Errors
/// Returns [`FirstHopEncodeError`] when control fields are invalid or `destination` is too short
pub fn encode_hsrp_v1(
    frame: &HsrpV1Frame,
    destination: &mut [u8],
) -> Result<usize, FirstHopEncodeError> {
    if frame.opcode > 2 || !matches!(frame.state, 0 | 1 | 2 | 4 | 8 | 16) {
        return Err(FirstHopEncodeError::InvalidField);
    }
    let Some(output) = destination.get_mut(..HSRP_V1_LEN) else {
        return Err(FirstHopEncodeError::BufferTooShort {
            needed: HSRP_V1_LEN,
            available: destination.len(),
        });
    };
    let [a, b, c, d] = frame.virtual_ip.octets();
    let bytes = [
        0,
        frame.opcode,
        frame.state,
        frame.hello_time,
        frame.hold_time,
        frame.priority,
        frame.group,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        a,
        b,
        c,
        d,
    ];
    output.copy_from_slice(&bytes);
    Ok(HSRP_V1_LEN)
}

/// Decode an `HSRPv2` Group State TLV and validate any trailing extension TLVs
///
/// # Errors
/// Returns [`FirstHopError`] when the TLV or trailing extensions are truncated, unsupported, or malformed
pub fn decode_hsrp_v2_frame(payload: &[u8]) -> Result<HsrpV2Frame, FirstHopError> {
    let header = decode_hsrp_v2(payload)?;
    let Some(fixed) = payload.first_chunk::<HSRP_V2_LEN>() else {
        return Err(FirstHopError::Truncated);
    };
    let identifier = read_array::<6>(fixed, 8)?;
    let priority = u32::from_be_bytes(read_array::<4>(fixed, 14)?);
    let hello_ms = u32::from_be_bytes(read_array::<4>(fixed, 18)?);
    let hold_ms = u32::from_be_bytes(read_array::<4>(fixed, 22)?);
    let virtual_ip = match header.family {
        IpFamily::V4 => IpAddr::V4(Ipv4Addr::from(read_array::<4>(fixed, 26)?)),
        IpFamily::V6 => IpAddr::V6(Ipv6Addr::from(read_array::<16>(fixed, 26)?)),
    };
    Ok(HsrpV2Frame {
        opcode: header.opcode,
        state: header.state,
        family: header.family,
        group: header.group,
        identifier,
        priority,
        hello_ms,
        hold_ms,
        virtual_ip,
    })
}

/// Encode an `HSRPv2` Group State TLV into `destination`
///
/// # Errors
/// Returns [`FirstHopEncodeError`] when fields or family are invalid or `destination` is too short
pub fn encode_hsrp_v2(
    frame: &HsrpV2Frame,
    destination: &mut [u8],
) -> Result<usize, FirstHopEncodeError> {
    if frame.opcode > 2 || frame.state > 6 || frame.group > 4095 {
        return Err(FirstHopEncodeError::InvalidField);
    }
    let (ip_version, ip_bytes) = match (frame.family, frame.virtual_ip) {
        (IpFamily::V4, IpAddr::V4(addr)) => {
            let mut bytes = [0_u8; 16];
            if let Some(prefix) = bytes.get_mut(..4) {
                prefix.copy_from_slice(&addr.octets());
            }
            (4_u8, bytes)
        }
        (IpFamily::V6, IpAddr::V6(addr)) => (6_u8, addr.octets()),
        _ => return Err(FirstHopEncodeError::FamilyMismatch),
    };
    let Some(output) = destination.get_mut(..HSRP_V2_LEN) else {
        return Err(FirstHopEncodeError::BufferTooShort {
            needed: HSRP_V2_LEN,
            available: destination.len(),
        });
    };
    let [group_hi, group_lo] = frame.group.to_be_bytes();
    let mut cursor = write_bytes(
        output,
        &[
            1,
            40,
            2,
            frame.opcode,
            frame.state,
            ip_version,
            group_hi,
            group_lo,
        ],
    );
    cursor = write_bytes(cursor, &frame.identifier);
    cursor = write_bytes(cursor, &frame.priority.to_be_bytes());
    cursor = write_bytes(cursor, &frame.hello_ms.to_be_bytes());
    cursor = write_bytes(cursor, &frame.hold_ms.to_be_bytes());
    cursor.copy_from_slice(&ip_bytes);
    Ok(HSRP_V2_LEN)
}

/// Decode a VRRP advertisement including its interval and virtual IP address list
///
/// Checksum verification is left to [`crate::checksum`] so callers can distinguish
/// structural errors from checksum mismatches
///
/// # Errors
/// Returns [`FirstHopError`] when the header or address list is truncated, unsupported, or malformed
pub fn decode_vrrp_frame(payload: &[u8], family: IpFamily) -> Result<VrrpFrame, FirstHopError> {
    let header = decode_vrrp(payload, family)?;
    let Some((&[_, _, _, _, byte4, byte5, _, _], rest)) =
        payload.split_first_chunk::<VRRP_HEADER_LEN>()
    else {
        return Err(FirstHopError::Truncated);
    };
    let max_adver_int = match header.version {
        2 => u16::from(byte5),
        3 => u16::from_be_bytes([byte4, byte5]) & 0x0fff,
        _ => return Err(FirstHopError::Unsupported),
    };
    let count = usize::from(header.address_count);
    let addresses = match family {
        IpFamily::V4 => {
            let addr_bytes = rest.get(..count * 4).ok_or(FirstHopError::Truncated)?;
            let (chunks, _) = addr_bytes.as_chunks::<4>();
            chunks
                .iter()
                .copied()
                .map(|octets| IpAddr::V4(Ipv4Addr::from(octets)))
                .collect()
        }
        IpFamily::V6 => {
            let addr_bytes = rest.get(..count * 16).ok_or(FirstHopError::Truncated)?;
            let (chunks, _) = addr_bytes.as_chunks::<16>();
            chunks
                .iter()
                .copied()
                .map(|octets| IpAddr::V6(Ipv6Addr::from(octets)))
                .collect()
        }
    };
    Ok(VrrpFrame {
        version: header.version,
        virtual_router_id: header.virtual_router_id,
        priority: header.priority,
        max_adver_int,
        addresses,
    })
}

/// Return the encoded byte length of a VRRP advertisement
///
/// # Errors
/// Returns [`FirstHopEncodeError`] when the version, interval, or addresses are invalid
pub fn vrrp_encoded_len(
    frame: &VrrpFrame,
    scope: VrrpChecksumScope,
) -> Result<usize, FirstHopEncodeError> {
    if frame.addresses.is_empty() || frame.addresses.len() > VRRP_MAX_ADDRESSES {
        return Err(FirstHopEncodeError::InvalidAddressCount {
            count: frame.addresses.len(),
        });
    }
    match (frame.version, scope) {
        (2, VrrpChecksumScope::Ipv4) => {
            if frame.max_adver_int > u16::from(u8::MAX) {
                return Err(FirstHopEncodeError::InvalidField);
            }
            if !frame.addresses.iter().all(IpAddr::is_ipv4) {
                return Err(FirstHopEncodeError::FamilyMismatch);
            }
            Ok(VRRP_HEADER_LEN + frame.addresses.len() * 4 + VRRP_V2_AUTH_TAIL_LEN)
        }
        (3, VrrpChecksumScope::Ipv4) => {
            if frame.max_adver_int > 0x0fff {
                return Err(FirstHopEncodeError::InvalidField);
            }
            if !frame.addresses.iter().all(IpAddr::is_ipv4) {
                return Err(FirstHopEncodeError::FamilyMismatch);
            }
            Ok(VRRP_HEADER_LEN + frame.addresses.len() * 4)
        }
        (3, VrrpChecksumScope::Ipv6 { .. }) => {
            if frame.max_adver_int > 0x0fff {
                return Err(FirstHopEncodeError::InvalidField);
            }
            if !frame.addresses.iter().all(IpAddr::is_ipv6) {
                return Err(FirstHopEncodeError::FamilyMismatch);
            }
            Ok(VRRP_HEADER_LEN + frame.addresses.len() * 16)
        }
        (2, VrrpChecksumScope::Ipv6 { .. }) => Err(FirstHopEncodeError::FamilyMismatch),
        _ => Err(FirstHopEncodeError::InvalidField),
    }
}

/// Encode a `VRRPv2` or `VRRPv3` advertisement and populate its checksum
///
/// # Errors
/// Returns [`FirstHopEncodeError`] when fields are invalid or `destination` is too short
pub fn encode_vrrp(
    frame: &VrrpFrame,
    scope: VrrpChecksumScope,
    destination: &mut [u8],
) -> Result<usize, FirstHopEncodeError> {
    let length = vrrp_encoded_len(frame, scope)?;
    let Some(output) = destination.get_mut(..length) else {
        return Err(FirstHopEncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };
    let count = u8::try_from(frame.addresses.len()).map_err(|_| {
        FirstHopEncodeError::InvalidAddressCount {
            count: frame.addresses.len(),
        }
    })?;
    let [int_high, int_low] = frame.max_adver_int.to_be_bytes();
    let (byte4, byte5) = if frame.version == 2 {
        (0, int_low)
    } else {
        (int_high & 0x0f, int_low)
    };
    let header = [
        (frame.version << 4) | 1,
        frame.virtual_router_id,
        frame.priority,
        count,
        byte4,
        byte5,
        0,
        0,
    ];
    {
        let mut cursor = write_bytes(output, &header);
        for addr in &frame.addresses {
            cursor = match addr {
                IpAddr::V4(v4) => write_bytes(cursor, &v4.octets()),
                IpAddr::V6(v6) => write_bytes(cursor, &v6.octets()),
            };
        }
        if frame.version == 2 {
            cursor.copy_from_slice(&[0; VRRP_V2_AUTH_TAIL_LEN]);
        }
    }
    let checksum = if frame.version == 2 {
        vrrp_v2_checksum(output)
    } else {
        vrrp_v3_checksum(output, scope)
    };
    if let Some(value) = checksum
        && let Some(slot) = output.get_mut(6..8)
    {
        slot.copy_from_slice(&value.to_be_bytes());
    }
    Ok(length)
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], FirstHopError> {
    bytes
        .get(offset..offset + N)
        .and_then(|slice| <[u8; N]>::try_from(slice).ok())
        .ok_or(FirstHopError::Truncated)
}

const fn write_bytes<'output>(output: &'output mut [u8], bytes: &[u8]) -> &'output mut [u8] {
    let (field, rest) = output.split_at_mut(bytes.len());
    field.copy_from_slice(bytes);
    rest
}
