//! Strict bounded decoding for unauthenticated GLBP Hello claims

use core::fmt;
use std::net::Ipv4Addr;

const HEADER_LEN: usize = 12;
const HELLO_TLV_LEN: usize = 28;
const MAX_TLVS: usize = 8;
const MAX_MESSAGE_LEN: usize = 512;

/// A GLBP Hello payload failed strict structural validation
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GlbpError {
    /// The payload ended within a declared header or TLV
    Truncated,
    /// The payload used a version, message class, address family, or TLV this codec does not support
    Unsupported,
    /// A fixed field, timer, identity, or TLV layout was internally inconsistent
    Malformed,
    /// The bounded message or TLV-count policy was exceeded
    LimitExceeded,
}

impl fmt::Display for GlbpError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => output.write_str("truncated GLBP Hello"),
            Self::Unsupported => output.write_str("unsupported GLBP version, class, or TLV"),
            Self::Malformed => output.write_str("malformed GLBP Hello"),
            Self::LimitExceeded => output.write_str("GLBP Hello exceeds bounded decode policy"),
        }
    }
}

impl std::error::Error for GlbpError {}

/// Authentication posture without retaining credential or digest bytes
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GlbpAuthPosture {
    /// No Authentication TLV was present
    None,
    /// A plaintext Authentication TLV was present; its bytes were discarded
    Plaintext,
    /// An MD5-string Authentication TLV was present; its bytes were discarded
    Md5String,
    /// An MD5 key-chain Authentication TLV was present; its bytes were discarded
    Md5Chain,
}

/// Virtual-gateway state values corroborated by Cisco election captures
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GlbpGatewayState {
    /// The candidate is only listening
    Listen,
    /// The candidate is participating in the election
    Speak,
    /// The candidate claims standby status
    Standby,
    /// The candidate claims active virtual-gateway status
    Active,
}

impl GlbpGatewayState {
    /// Decode one corroborated wire state
    const fn decode(value: u8) -> Result<Self, GlbpError> {
        match value {
            4 => Ok(Self::Listen),
            8 => Ok(Self::Speak),
            16 => Ok(Self::Standby),
            32 => Ok(Self::Active),
            _ => Err(GlbpError::Malformed),
        }
    }

    /// Return the exact wire value
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::Listen => 4,
            Self::Speak => 8,
            Self::Standby => 16,
            Self::Active => 32,
        }
    }
}

/// One strictly decoded `GLBPv1` IPv4 multicast Hello
///
/// Authentication material is intentionally reduced to posture before this value is returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlbpHello {
    /// Ten-bit gateway group
    pub group: u16,
    /// Sender's claimed GLBP owner identity
    pub owner_id: [u8; 6],
    /// Claimed virtual-gateway election state
    pub state: GlbpGatewayState,
    /// Claimed election priority
    pub priority: u8,
    /// Hello interval in milliseconds
    pub hello_millis: u32,
    /// Hold interval in milliseconds
    pub hold_millis: u32,
    /// Redirect interval in seconds
    pub redirect_seconds: u16,
    /// Virtual-forwarder timeout in seconds
    pub forwarder_timeout_seconds: u16,
    /// Claimed IPv4 virtual gateway
    pub virtual_ip: Ipv4Addr,
    /// Redacted authentication posture
    pub authentication: GlbpAuthPosture,
}

/// Decode one strict `GLBPv1` IPv4 Hello payload
///
/// The input begins at the twelve-byte GLBP base header. Ethernet, IPv4, UDP, TTL, and checksum
/// validation belong to the enclosing active decoder.
///
/// # Errors
/// Rejects truncated data, non-Hello classes, reserved-field use, unsupported TLVs, ambiguous
/// duplicate TLVs, invalid identities, invalid timers, and bounded-policy violations.
pub fn decode_glbp_hello(payload: &[u8]) -> Result<GlbpHello, GlbpError> {
    if payload.len() > MAX_MESSAGE_LEN {
        return Err(GlbpError::LimitExceeded);
    }
    let Some((
        &[
            version,
            class,
            group_high,
            group_low,
            reserved_high,
            reserved_low,
            owner @ ..,
        ],
        tail,
    )) = payload.split_first_chunk::<HEADER_LEN>()
    else {
        return Err(GlbpError::Truncated);
    };
    let group = u16::from_be_bytes([group_high, group_low]);
    let owner_id = owner;
    if version != 1 || class != 0 {
        return Err(GlbpError::Unsupported);
    }
    if group > 1023 || reserved_high != 0 || reserved_low != 0 || !valid_unicast(owner_id) {
        return Err(GlbpError::Malformed);
    }

    let mut remaining = tail;
    let mut hello = None;
    let mut authentication = GlbpAuthPosture::None;
    let mut saw_authentication = false;
    let mut tlvs = 0_usize;
    while !remaining.is_empty() {
        tlvs = tlvs.saturating_add(1);
        if tlvs > MAX_TLVS {
            return Err(GlbpError::LimitExceeded);
        }
        let [kind, length, rest @ ..] = remaining else {
            return Err(GlbpError::Truncated);
        };
        let length = usize::from(*length);
        if length < 2 {
            return Err(GlbpError::Malformed);
        }
        let body_len = length - 2;
        let body = rest.get(..body_len).ok_or(GlbpError::Truncated)?;
        remaining = rest.get(body_len..).ok_or(GlbpError::Truncated)?;
        match *kind {
            1 => {
                if hello.is_some() || length != HELLO_TLV_LEN {
                    return Err(GlbpError::Malformed);
                }
                hello = Some(decode_hello_tlv(body)?);
            }
            3 => {
                if saw_authentication {
                    return Err(GlbpError::Malformed);
                }
                authentication = decode_authentication(body)?;
                saw_authentication = true;
            }
            _ => return Err(GlbpError::Unsupported),
        }
    }
    let mut hello = hello.ok_or(GlbpError::Malformed)?;
    hello.group = group;
    hello.owner_id = owner_id;
    hello.authentication = authentication;
    Ok(hello)
}

fn decode_hello_tlv(body: &[u8]) -> Result<GlbpHello, GlbpError> {
    let bytes: &[u8; 26] = body.try_into().map_err(|_| GlbpError::Truncated)?;
    let &[
        reserved0,
        state,
        reserved1,
        priority,
        reserved2,
        reserved3,
        h0,
        h1,
        h2,
        h3,
        d0,
        d1,
        d2,
        d3,
        r0,
        r1,
        f0,
        f1,
        reserved4,
        reserved5,
        family,
        address_len,
        a,
        b,
        c,
        d,
    ] = bytes;
    let hello_millis = u32::from_be_bytes([h0, h1, h2, h3]);
    let hold_millis = u32::from_be_bytes([d0, d1, d2, d3]);
    let redirect_seconds = u16::from_be_bytes([r0, r1]);
    let forwarder_timeout_seconds = u16::from_be_bytes([f0, f1]);
    // Cisco GLBP permits redirect_seconds == 0 ("never expire"), while forwarder timeout must exceed redirect
    if [
        reserved0, reserved1, reserved2, reserved3, reserved4, reserved5,
    ]
    .iter()
    .any(|value| *value != 0)
        || priority == 0
        || hello_millis == 0
        || hold_millis <= hello_millis
        || forwarder_timeout_seconds <= redirect_seconds
        || family != 1
        || address_len != 4
    {
        return Err(GlbpError::Malformed);
    }
    Ok(GlbpHello {
        group: 0,
        owner_id: [0; 6],
        state: GlbpGatewayState::decode(state)?,
        priority,
        hello_millis,
        hold_millis,
        redirect_seconds,
        forwarder_timeout_seconds,
        virtual_ip: Ipv4Addr::new(a, b, c, d),
        authentication: GlbpAuthPosture::None,
    })
}

fn decode_authentication(body: &[u8]) -> Result<GlbpAuthPosture, GlbpError> {
    let [kind, advertised_len, value @ ..] = body else {
        return Err(GlbpError::Truncated);
    };
    if usize::from(*advertised_len) != value.len() {
        return Err(GlbpError::Malformed);
    }
    match *kind {
        0 if value.is_empty() => Ok(GlbpAuthPosture::None),
        1 if !value.is_empty() => Ok(GlbpAuthPosture::Plaintext),
        2 if !value.is_empty() => Ok(GlbpAuthPosture::Md5String),
        3 if !value.is_empty() => Ok(GlbpAuthPosture::Md5Chain),
        0..=3 => Err(GlbpError::Malformed),
        _ => Err(GlbpError::Unsupported),
    }
}

const fn valid_unicast(mac: [u8; 6]) -> bool {
    !matches!(mac, [0, 0, 0, 0, 0, 0]) && mac[0] & 1 == 0
}
