//! Bounded EVPN Route Type 2 decoding and route-history consistency analysis

mod analysis;

pub use analysis::{EvpnAnalysis, EvpnFinding, analyze_route_observations};

use std::{fmt, net::IpAddr};

const ROUTE_TYPE_MAC_IP: u8 = 2;
const MAC_ADDRESS_BITS: u8 = 48;
const MAC_MOBILITY_TYPE: u8 = 0x06;
const MAC_MOBILITY_SUBTYPE: u8 = 0;
const MAC_MOBILITY_STICKY: u8 = 1;
const MAX_NLRI_BYTES: usize = 64;
const MAX_VNI: u32 = 0x00ff_ffff;

/// EVPN decoding or consistency-analysis failure
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EvpnError {
    /// The NLRI or extended community is structurally invalid
    Malformed,
    /// The input exceeds a fixed analysis budget
    Budget,
    /// A MAC, IP, Ethernet tag, VNI, or path identity is invalid
    InvalidIdentity,
    /// The expected Ethernet-tag mapping table contains a duplicate tag
    DuplicateMapping,
}

impl fmt::Display for EvpnError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::Malformed => "malformed EVPN route data",
            Self::Budget => "EVPN analysis budget exceeded",
            Self::InvalidIdentity => "invalid EVPN identity or mapping",
            Self::DuplicateMapping => "duplicate expected EVPN Ethernet-tag mapping",
        })
    }
}

impl std::error::Error for EvpnError {}

/// Strictly decoded EVPN Route Type 2 MAC/IP Advertisement NLRI
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MacIpAdvertisement {
    route_distinguisher: [u8; 8],
    ethernet_segment_identifier: [u8; 10],
    ethernet_tag: u32,
    mac: [u8; 6],
    ip: Option<IpAddr>,
    label_or_vni: u32,
    second_label: Option<u32>,
}

impl MacIpAdvertisement {
    /// Return the eight-byte route distinguisher
    #[must_use]
    pub const fn route_distinguisher(&self) -> [u8; 8] {
        self.route_distinguisher
    }

    /// Return the ten-byte Ethernet Segment Identifier
    #[must_use]
    pub const fn ethernet_segment_identifier(&self) -> [u8; 10] {
        self.ethernet_segment_identifier
    }

    /// Return the advertised Ethernet Tag ID
    #[must_use]
    pub const fn ethernet_tag(&self) -> u32 {
        self.ethernet_tag
    }

    /// Return the advertised MAC address
    #[must_use]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Return the optional advertised IPv4 or IPv6 address
    #[must_use]
    pub const fn ip(&self) -> Option<IpAddr> {
        self.ip
    }

    /// Return the raw 24-bit label field, used as a VNI by VXLAN EVPN
    #[must_use]
    pub const fn label_or_vni(&self) -> u32 {
        self.label_or_vni
    }

    /// Return the optional second raw 24-bit label field
    #[must_use]
    pub const fn second_label(&self) -> Option<u32> {
        self.second_label
    }
}

/// Decode one complete EVPN Route Type 2 NLRI, including type and length octets
///
/// # Errors
///
/// Returns an error for an unsupported route type, inconsistent lengths,
/// invalid identities, or data exceeding the fixed NLRI budget.
pub fn decode_mac_ip_advertisement(input: &[u8]) -> Result<MacIpAdvertisement, EvpnError> {
    if input.len() > MAX_NLRI_BYTES {
        return Err(EvpnError::Budget);
    }
    let (&route_type, rest) = input.split_first().ok_or(EvpnError::Malformed)?;
    let (&declared, body) = rest.split_first().ok_or(EvpnError::Malformed)?;
    if route_type != ROUTE_TYPE_MAC_IP || usize::from(declared) != body.len() {
        return Err(EvpnError::Malformed);
    }

    let route_distinguisher = array::<8>(body, 0)?;
    let ethernet_segment_identifier = array::<10>(body, 8)?;
    let ethernet_tag = u32::from_be_bytes(array::<4>(body, 18)?);
    if body.get(22).copied() != Some(MAC_ADDRESS_BITS) {
        return Err(EvpnError::Malformed);
    }
    let mac = array::<6>(body, 23)?;
    if !unicast_mac(mac) {
        return Err(EvpnError::InvalidIdentity);
    }
    let ip_bits = body.get(29).copied().ok_or(EvpnError::Malformed)?;
    let (ip, ip_length) = match ip_bits {
        0 => (None, 0),
        32 => (
            Some(IpAddr::V4(std::net::Ipv4Addr::from(array::<4>(body, 30)?))),
            4,
        ),
        128 => (
            Some(IpAddr::V6(std::net::Ipv6Addr::from(array::<16>(body, 30)?))),
            16,
        ),
        _ => return Err(EvpnError::Malformed),
    };
    let label_offset = 30_usize
        .checked_add(ip_length)
        .ok_or(EvpnError::Malformed)?;
    let label_or_vni = u24(array::<3>(body, label_offset)?);
    let trailing = body.get(label_offset + 3..).ok_or(EvpnError::Malformed)?;
    let second_label = match trailing {
        [] => None,
        [high, middle, low] => Some(u24([*high, *middle, *low])),
        _ => return Err(EvpnError::Malformed),
    };
    Ok(MacIpAdvertisement {
        route_distinguisher,
        ethernet_segment_identifier,
        ethernet_tag,
        mac,
        ip,
        label_or_vni,
        second_label,
    })
}

/// MAC Mobility extended-community state used for ordering and sticky-MAC checks
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MacMobility {
    sequence: u32,
    sticky: bool,
}

impl MacMobility {
    /// Construct typed mobility state from an already decoded route attribute
    #[must_use]
    pub const fn new(sequence: u32, sticky: bool) -> Self {
        Self { sequence, sticky }
    }

    /// Return the mobility sequence number
    #[must_use]
    pub const fn sequence(self) -> u32 {
        self.sequence
    }

    /// Return whether the static/sticky flag is asserted
    #[must_use]
    pub const fn sticky(self) -> bool {
        self.sticky
    }
}

/// Decode one complete eight-byte EVPN MAC Mobility extended community
///
/// # Errors
///
/// Returns an error when the type, subtype, flags, reserved byte, or sequence
/// encoding is not the strict RFC 7432 shape.
pub fn decode_mac_mobility(input: &[u8]) -> Result<MacMobility, EvpnError> {
    let [kind, subtype, flags, reserved, sequence @ ..] = input else {
        return Err(EvpnError::Malformed);
    };
    if *kind != MAC_MOBILITY_TYPE
        || *subtype != MAC_MOBILITY_SUBTYPE
        || flags & !MAC_MOBILITY_STICKY != 0
        || *reserved != 0
    {
        return Err(EvpnError::Malformed);
    }
    let sequence = u32::from_be_bytes(sequence.try_into().map_err(|_| EvpnError::Malformed)?);
    Ok(MacMobility::new(sequence, flags & MAC_MOBILITY_STICKY != 0))
}

/// Expected mapping between one Ethernet Tag ID and one VXLAN VNI
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthernetTagVniMapping {
    ethernet_tag: u32,
    vni: u32,
}

impl EthernetTagVniMapping {
    /// Validate one expected Ethernet-tag-to-VNI mapping
    ///
    /// # Errors
    ///
    /// Returns an error when the VNI is zero or exceeds 24 bits.
    pub const fn new(ethernet_tag: u32, vni: u32) -> Result<Self, EvpnError> {
        if vni == 0 || vni > MAX_VNI {
            return Err(EvpnError::InvalidIdentity);
        }
        Ok(Self { ethernet_tag, vni })
    }

    /// Return the Ethernet Tag ID
    #[must_use]
    pub const fn ethernet_tag(self) -> u32 {
        self.ethernet_tag
    }

    /// Return the expected VNI
    #[must_use]
    pub const fn vni(self) -> u32 {
        self.vni
    }
}

/// One Route Type 2 observation enriched with data-plane path context
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvpnRouteObservation {
    route: MacIpAdvertisement,
    next_hop: IpAddr,
    vtep: IpAddr,
    vni: u32,
    mobility: Option<MacMobility>,
}

impl EvpnRouteObservation {
    /// Validate one route and its observed next-hop/VTEP context
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid VNI, unusable path address, or mixed
    /// next-hop and VTEP address families.
    pub const fn new(
        route: MacIpAdvertisement,
        next_hop: IpAddr,
        vtep: IpAddr,
        vni: u32,
        mobility: Option<MacMobility>,
    ) -> Result<Self, EvpnError> {
        if vni == 0
            || vni > MAX_VNI
            || !usable_ip(next_hop)
            || !usable_ip(vtep)
            || !same_family(next_hop, vtep)
        {
            return Err(EvpnError::InvalidIdentity);
        }
        Ok(Self {
            route,
            next_hop,
            vtep,
            vni,
            mobility,
        })
    }

    /// Return the decoded EVPN route
    #[must_use]
    pub const fn route(&self) -> &MacIpAdvertisement {
        &self.route
    }

    /// Return the BGP next hop associated with this observation
    #[must_use]
    pub const fn next_hop(&self) -> IpAddr {
        self.next_hop
    }

    /// Return the resolved VTEP associated with this observation
    #[must_use]
    pub const fn vtep(&self) -> IpAddr {
        self.vtep
    }

    /// Return the resolved VNI
    #[must_use]
    pub const fn vni(&self) -> u32 {
        self.vni
    }

    /// Return optional MAC Mobility state
    #[must_use]
    pub const fn mobility(&self) -> Option<MacMobility> {
        self.mobility
    }
}

fn array<const N: usize>(input: &[u8], offset: usize) -> Result<[u8; N], EvpnError> {
    input
        .get(offset..offset.checked_add(N).ok_or(EvpnError::Malformed)?)
        .ok_or(EvpnError::Malformed)?
        .try_into()
        .map_err(|_| EvpnError::Malformed)
}

const fn u24(bytes: [u8; 3]) -> u32 {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])
}

const fn unicast_mac(mac: [u8; 6]) -> bool {
    !matches!(mac, [0, 0, 0, 0, 0, 0]) && mac[0] & 1 == 0
}

const fn same_family(first: IpAddr, second: IpAddr) -> bool {
    matches!(
        (first, second),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

const fn usable_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(value) => {
            !value.is_unspecified()
                && !value.is_loopback()
                && !value.is_multicast()
                && !value.is_broadcast()
        }
        IpAddr::V6(value) => {
            !value.is_unspecified() && !value.is_loopback() && !value.is_multicast()
        }
    }
}
