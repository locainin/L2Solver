//! Bounded EVPN Route Type 2 decoding and route-history consistency analysis

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    net::IpAddr,
};

const ROUTE_TYPE_MAC_IP: u8 = 2;
const MAC_ADDRESS_BITS: u8 = 48;
const MAC_MOBILITY_TYPE: u8 = 0x06;
const MAC_MOBILITY_SUBTYPE: u8 = 0;
const MAC_MOBILITY_STICKY: u8 = 1;
const MAX_NLRI_BYTES: usize = 64;
const MAX_ROUTES: usize = 4096;
const MAX_MAPPINGS: usize = 1024;
const MAX_VNI: u32 = 0x00ff_ffff;
const ZERO_ESI: [u8; 10] = [0; 10];

type BroadcastDomain = (u32, u32);
type RouteIdentity = (BroadcastDomain, [u8; 6], Option<IpAddr>);
type SequencedRouteIdentity = (BroadcastDomain, [u8; 6], Option<IpAddr>, u32);
type OwnerIdentity = (IpAddr, [u8; 10]);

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

/// One EVPN route-consistency finding
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EvpnFinding {
    /// One Ethernet Tag ID resolved to an unexpected VNI
    EthernetTagVniMismatch {
        ethernet_tag: u32,
        expected: u32,
        observed: u32,
    },
    /// A later observation regressed its MAC Mobility sequence number
    MobilitySequenceRegression {
        mac: [u8; 6],
        previous: u32,
        observed: u32,
    },
    /// A sticky MAC appeared behind a different VTEP
    StickyMacViolation {
        mac: [u8; 6],
        pinned: IpAddr,
        observed: IpAddr,
    },
    /// The same MAC/IP tuple appeared concurrently behind distinct VTEPs
    DuplicateMacIp {
        mac: [u8; 6],
        ip: Option<IpAddr>,
        first: IpAddr,
        observed: IpAddr,
    },
    /// The same route identity and sequence resolved to conflicting path context
    ConflictingPath {
        mac: [u8; 6],
        ip: Option<IpAddr>,
        sequence: Option<u32>,
    },
    /// A MAC moved from one VTEP to another and then back with increasing sequences
    MacMobilityOscillation {
        mac: [u8; 6],
        first: IpAddr,
        second: IpAddr,
        returned: IpAddr,
    },
}

/// Bounded EVPN route-consistency analysis result
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvpnAnalysis {
    route_count: usize,
    findings: Vec<EvpnFinding>,
}

impl EvpnAnalysis {
    /// Return the number of analyzed observations
    #[must_use]
    pub const fn route_count(&self) -> usize {
        self.route_count
    }

    /// Return all deterministic consistency findings
    #[must_use]
    pub fn findings(&self) -> &[EvpnFinding] {
        &self.findings
    }
}

/// Analyze an ordered EVPN route history without opening or mutating a BGP session
///
/// # Errors
///
/// Returns an error when an input budget is exceeded or the expected mapping
/// table contains the same Ethernet Tag ID more than once.
pub fn analyze_route_observations(
    routes: &[EvpnRouteObservation],
    expected_mappings: &[EthernetTagVniMapping],
) -> Result<EvpnAnalysis, EvpnError> {
    if routes.len() > MAX_ROUTES || expected_mappings.len() > MAX_MAPPINGS {
        return Err(EvpnError::Budget);
    }
    let mut mappings = BTreeMap::new();
    for mapping in expected_mappings {
        if mappings.insert(mapping.ethernet_tag, mapping.vni).is_some() {
            return Err(EvpnError::DuplicateMapping);
        }
    }

    let mut state = AnalysisState::new(mappings);
    for observation in routes {
        state.inspect(observation);
    }

    Ok(EvpnAnalysis {
        route_count: routes.len(),
        findings: state.findings,
    })
}

#[derive(Default)]
struct MacState {
    latest_sequence: Option<u32>,
    sticky_owner: Option<(OwnerIdentity, u32)>,
    // Retain only the last two distinct owner transitions needed for A->B->A oscillation checks
    recent: [Option<(OwnerIdentity, u32)>; 2],
}

struct ExactPathState {
    esi: [u8; 10],
    // Retain the first observed next-hop for each VTEP so shared-ESI peers still detect per-VTEP conflicts
    vtep_next_hops: BTreeMap<IpAddr, IpAddr>,
}

struct AnalysisState {
    mappings: BTreeMap<u32, u32>,
    findings: Vec<EvpnFinding>,
    active_route: BTreeMap<RouteIdentity, (OwnerIdentity, u32)>,
    exact_path: BTreeMap<SequencedRouteIdentity, ExactPathState>,
    macs: BTreeMap<(BroadcastDomain, [u8; 6]), MacState>,
}

impl AnalysisState {
    const fn new(mappings: BTreeMap<u32, u32>) -> Self {
        Self {
            mappings,
            findings: Vec::new(),
            active_route: BTreeMap::new(),
            exact_path: BTreeMap::new(),
            macs: BTreeMap::new(),
        }
    }

    fn inspect(&mut self, observation: &EvpnRouteObservation) {
        let route = observation.route;
        let mac = route.mac;
        let ip = route.ip;
        let esi = route.ethernet_segment_identifier;
        let sequence = observation.mobility.map(MacMobility::sequence);
        // RFC 7432 §15 treats an absent MAC Mobility extended community as sequence 0
        let effective_seq = sequence.unwrap_or(0);
        let owner = (observation.vtep, esi);
        let expected_vni = self.mappings.get(&route.ethernet_tag).copied();
        if let Some(expected) = expected_vni
            && expected != observation.vni
        {
            self.findings.push(EvpnFinding::EthernetTagVniMismatch {
                ethernet_tag: route.ethernet_tag,
                expected,
                observed: observation.vni,
            });
        }
        // Scope route history to the broadcast domain while still correlating mismatched VNIs on a mapped Ethernet tag
        let domain = (route.ethernet_tag, expected_vni.unwrap_or(observation.vni));
        let prior_owner =
            self.route_path(domain, mac, ip, sequence, effective_seq, owner, observation);
        let mac_state = self.macs.entry((domain, mac)).or_default();
        if let Some(previous) = mac_state.latest_sequence
            && effective_seq < previous
        {
            self.findings.push(EvpnFinding::MobilitySequenceRegression {
                mac,
                previous,
                observed: effective_seq,
            });
        }
        mac_state.latest_sequence = Some(
            mac_state
                .latest_sequence
                .map_or(effective_seq, |prev| prev.max(effective_seq)),
        );
        let is_sticky = observation.mobility.is_some_and(MacMobility::sticky);
        if is_sticky {
            if !same_owner(prior_owner, owner) {
                self.findings.push(EvpnFinding::StickyMacViolation {
                    mac,
                    pinned: prior_owner.0,
                    observed: observation.vtep,
                });
            }
            if mac_state.sticky_owner.is_none() {
                mac_state.sticky_owner = Some((owner, effective_seq));
            }
        }
        if let Some((pinned, pinned_seq)) = mac_state.sticky_owner {
            if !same_owner(pinned, owner) {
                self.findings.push(EvpnFinding::StickyMacViolation {
                    mac,
                    pinned: pinned.0,
                    observed: observation.vtep,
                });
            } else if effective_seq >= pinned_seq {
                // Refresh sticky owner identity on a non-regressing same-VTEP ESI update
                mac_state.sticky_owner = Some((owner, effective_seq));
            }
        }
        record_oscillation(mac, owner, effective_seq, mac_state, &mut self.findings);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "route path validation keeps broadcast domain, route identity, sequence, owner, and observation explicit"
    )]
    fn route_path(
        &mut self,
        domain: BroadcastDomain,
        mac: [u8; 6],
        ip: Option<IpAddr>,
        sequence: Option<u32>,
        effective_seq: u32,
        owner: OwnerIdentity,
        observation: &EvpnRouteObservation,
    ) -> OwnerIdentity {
        let esi = owner.1;
        let prior_owner = match self.active_route.entry((domain, mac, ip)) {
            Entry::Occupied(mut entry) => {
                let (active_owner, active_seq) = *entry.get();
                if same_owner(active_owner, owner) {
                    // Refresh owner identity when a non-regressing advertisement updates the ESI on the same VTEP
                    let next_owner = if effective_seq >= active_seq {
                        owner
                    } else {
                        active_owner
                    };
                    entry.insert((next_owner, active_seq.max(effective_seq)));
                } else if effective_seq > active_seq {
                    // A strictly higher mobility sequence supersedes the previous owner instead of duplicating it
                    entry.insert((owner, effective_seq));
                } else {
                    self.findings.push(EvpnFinding::DuplicateMacIp {
                        mac,
                        ip,
                        first: active_owner.0,
                        observed: observation.vtep,
                    });
                }
                active_owner
            }
            Entry::Vacant(entry) => entry.insert((owner, effective_seq)).0,
        };
        // Key by normalized effective_seq so absent mobility (0) and explicit Some(0) collide cleanly
        match self.exact_path.entry((domain, mac, ip, effective_seq)) {
            Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let shared_nonzero_esi = esi != ZERO_ESI && state.esi == esi;
                let conflict = if state.esi != esi {
                    true
                } else if let Some(&prev_next_hop) = state.vtep_next_hops.get(&observation.vtep) {
                    prev_next_hop != observation.next_hop
                } else if shared_nonzero_esi {
                    // All-active multihomed PEs share one nonzero ESI; retain each PE's next-hop independently
                    state
                        .vtep_next_hops
                        .insert(observation.vtep, observation.next_hop);
                    false
                } else {
                    true
                };
                if conflict {
                    self.findings
                        .push(EvpnFinding::ConflictingPath { mac, ip, sequence });
                }
            }
            Entry::Vacant(entry) => {
                let mut vtep_next_hops = BTreeMap::new();
                vtep_next_hops.insert(observation.vtep, observation.next_hop);
                entry.insert(ExactPathState {
                    esi,
                    vtep_next_hops,
                });
            }
        }
        prior_owner
    }
}

fn record_oscillation(
    mac: [u8; 6],
    owner: OwnerIdentity,
    effective_seq: u32,
    mac_state: &mut MacState,
    findings: &mut Vec<EvpnFinding>,
) {
    let current = (owner, effective_seq);
    if let [Some(first), Some(second)] = mac_state.recent
        && same_owner(first.0, current.0)
        && !same_owner(first.0, second.0)
        && increasing(first.1, second.1, current.1)
    {
        findings.push(EvpnFinding::MacMobilityOscillation {
            mac,
            first: first.0.0,
            second: second.0.0,
            returned: current.0.0,
        });
    }
    // Keep the last two distinct owner transitions so repeated advertisements or same-ES peers do not mask A->B->A oscillation
    match mac_state.recent[1] {
        Some((prev_owner, prev_seq)) if same_owner(prev_owner, current.0) => {
            // Refresh owner identity when a non-regressing advertisement updates the ESI on the same VTEP
            let next_owner = if current.1 >= prev_seq {
                current.0
            } else {
                prev_owner
            };
            mac_state.recent[1] = Some((next_owner, prev_seq.max(current.1)));
        }
        _ => {
            mac_state.recent = [mac_state.recent[1], Some(current)];
        }
    }
}

fn same_owner(first: OwnerIdentity, second: OwnerIdentity) -> bool {
    first.0 == second.0 || (first.1 != ZERO_ESI && first.1 == second.1)
}

const fn increasing(first: u32, second: u32, third: u32) -> bool {
    first < second && second < third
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
