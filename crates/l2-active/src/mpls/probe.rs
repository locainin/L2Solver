//! Active single- or double-label MPLS transport assessments

use std::{fmt, net::Ipv4Addr, num::NonZeroU16, sync::atomic::AtomicBool, time::Instant};

use l2_canary::{Canary, CanaryIdentity, SessionKey};
use l2_onpath::MacAddress;
use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, IpAddress, IpProtocol, TcpPacket, TcpSeqNumber};

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until, deadline_for},
    wire::{
        ETHERNET_HEADER_LEN, IPV4_HEADER_LEN, UDP_HEADER_LEN, fill_ipv4_header, fill_udp_header,
        valid_canary_payload, write_ethernet_header,
    },
};

use super::{MplsObservation, MplsReport, wire};

/// One exact MPLS/UDP canary is sent per assessment
pub const MPLS_PROBE_SENDS: u8 = 1;
const MAX_LABEL: u32 = 0x0f_ffff;
const MIN_UNRESERVED_LABEL: u32 = 16;
const MPLS_TTL: u8 = 64;
const MPLS_ETHER_TYPE: u16 = 0x8847;
const TCP_HEADER_LEN: usize = 20;
const ICMP_ECHO_HEADER_LEN: usize = 8;
const TCP_WINDOW: u16 = 64_240;

/// Operator-selected MPLS label stack
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MplsProbeLabels {
    /// One ordinary, non-reserved label
    Single(u32),
    /// Outer and inner ordinary labels in wire order
    Double { outer: u32, inner: u32 },
}

/// An active typed MPLS packet could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum MplsProbeError {
    /// Labels must be ordinary 20-bit values outside the reserved range
    InvalidLabel,
    /// Source and destination addresses must be distinct usable unicast IPv4 addresses
    InvalidAddress,
    /// Canary authentication failed for the supplied key scope
    Key(l2_canary::KeyError),
    /// The Ethernet frame could not be encoded
    Encode(l2_core::EncodeError),
    /// A fixed protocol length could not be represented
    Length,
    /// The fixed canary payload does not match its typed identity fields
    InvalidPayload,
}

impl fmt::Display for MplsProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLabel => output
                .write_str("MPLS probe labels must be ordinary values from 16 through 1048575"),
            Self::InvalidAddress => output.write_str(
                "MPLS source and destination must be distinct usable unicast IPv4 addresses",
            ),
            Self::Key(error) => write!(output, "cannot authenticate MPLS canary payload: {error}"),
            Self::Encode(error) => write!(output, "cannot encode MPLS Ethernet frame: {error}"),
            Self::Length => output.write_str("MPLS probe protocol length is not representable"),
            Self::InvalidPayload => {
                output.write_str("MPLS canary payload does not match its typed identity")
            }
        }
    }
}

impl std::error::Error for MplsProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::InvalidLabel | Self::InvalidAddress | Self::Length | Self::InvalidPayload => None,
        }
    }
}

/// One authenticated UDP payload beneath one or two MPLS labels
#[derive(Clone, Debug)]
pub struct MplsUdpProbe {
    base: MplsProbeBase,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    canary_identity: CanaryIdentity,
    payload: [u8; l2_canary::WIRE_LEN],
}

impl MplsUdpProbe {
    /// Encode one MPLS/IPv4/UDP packet carrying an HMAC-authenticated canary
    ///
    /// # Errors
    /// Rejects reserved labels, unusable addresses, key-scope failures, and encoding errors
    #[expect(
        clippy::too_many_arguments,
        reason = "MPLS, IPv4, UDP, and authentication scope are all explicit wire fields"
    )]
    pub fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        validate_addresses(source_ip, destination_ip)?;
        let payload = l2_canary::encode(canary, key).map_err(MplsProbeError::Key)?;
        Self::build(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            canary.identity(),
            payload,
            limits,
        )
    }

    /// Reconstruct one probe from an already-authenticated fixed canary payload
    ///
    /// The privileged helper uses this boundary after receiving typed fields from the
    /// unprivileged frontend. The fixed payload version and identity fields are checked before
    /// the Ethernet frame is independently encoded.
    ///
    /// # Errors
    /// Rejects invalid labels, addresses, payload identity, or frame encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "MPLS, IPv4, UDP, and authenticated payload scope remain explicit"
    )]
    pub fn from_authenticated_payload(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        canary_identity: CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        validate_addresses(source_ip, destination_ip)?;
        if !valid_canary_payload(&payload, canary_identity) {
            return Err(MplsProbeError::InvalidPayload);
        }
        Self::build(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            canary_identity,
            payload,
            limits,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "MPLS, IPv4, UDP, and authenticated payload scope remain explicit"
    )]
    fn build(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        canary_identity: CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        let base = MplsProbeBase::new(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            limits,
            |label_values| {
                encode_udp(
                    source_mac,
                    destination_mac,
                    label_values,
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    &payload,
                )
            },
        )?;
        Ok(Self {
            base,
            source_port,
            destination_port,
            canary_identity,
            payload,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.base.source_mac
    }

    /// Return the selected unicast Ethernet destination
    #[must_use]
    pub const fn destination_mac(&self) -> MacAddress {
        self.base.destination_mac
    }

    /// Borrow the one- or two-entry label stack in wire order
    #[must_use]
    pub fn labels(&self) -> &[u32] {
        self.base.labels()
    }

    /// Return the inner IPv4 source
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.base.source_ip
    }

    /// Return the inner IPv4 destination
    #[must_use]
    pub const fn destination_ip(&self) -> Ipv4Addr {
        self.base.destination_ip
    }

    /// Return the inner UDP source port
    #[must_use]
    pub const fn source_port(&self) -> NonZeroU16 {
        self.source_port
    }

    /// Return the inner UDP destination port
    #[must_use]
    pub const fn destination_port(&self) -> NonZeroU16 {
        self.destination_port
    }

    /// Return the authenticated canary identity
    #[must_use]
    pub const fn canary_identity(&self) -> CanaryIdentity {
        self.canary_identity
    }

    /// Return the exact authenticated inner UDP payload
    #[must_use]
    pub const fn payload(&self) -> &[u8; l2_canary::WIRE_LEN] {
        &self.payload
    }

    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.base.limits
    }

    /// Borrow the exact FCS-free Ethernet frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.base.frame
    }

    /// Send the exact frame once and collect scoped MPLS responses
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<MplsReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.base.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MplsReport, RunError> {
        self.base.run_until(link, cancelled, deadline)
    }
}

#[derive(Clone, Debug)]
struct MplsProbeBase {
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: [u32; 2],
    label_count: u8,
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    limits: Limits,
    frame: Vec<u8>,
}

impl MplsProbeBase {
    fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        limits: Limits,
        encode_transport: impl FnOnce(&[u32]) -> Result<Vec<u8>, MplsProbeError>,
    ) -> Result<Self, MplsProbeError> {
        validate_addresses(source_ip, destination_ip)?;
        let (labels, label_count) = label_values(labels)?;
        let label_slice = labels
            .get(..usize::from(label_count))
            .ok_or(MplsProbeError::InvalidLabel)?;
        let frame = encode_transport(label_slice)?;
        Ok(Self {
            source_mac,
            destination_mac,
            labels,
            label_count,
            source_ip,
            destination_ip,
            limits,
            frame,
        })
    }

    fn labels(&self) -> &[u32] {
        self.labels
            .get(..usize::from(self.label_count))
            .unwrap_or(&[])
    }

    fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MplsReport, RunError> {
        let collected = collect_single_until(
            link,
            &self.frame,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                wire::classify(frame.bytes(), self.source_mac).map_or(
                    CollectAction::Unmatched,
                    |parsed| {
                        CollectAction::Retain(MplsObservation {
                            frame,
                            evidence: parsed.evidence,
                            label_count: parsed.label_count,
                        })
                    },
                )
            },
        )?;
        Ok(MplsReport {
            observations: collected.observations,
            unrelated_packets: collected.unmatched_packets,
            expected_top_label: self.labels().first().copied(),
            summary: collected.summary,
        })
    }
}

/// One minimal IPv4 TCP SYN beneath one or two MPLS labels
#[derive(Clone, Debug)]
pub struct MplsTcpSynProbe {
    base: MplsProbeBase,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    sequence: u32,
}

impl MplsTcpSynProbe {
    /// Encode one MPLS/IPv4 TCP SYN with no TCP options or payload
    ///
    /// # Errors
    /// Rejects reserved labels, unusable addresses, and encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor keeps each MPLS, IPv4, and TCP wire field explicit"
    )]
    pub fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        sequence: u32,
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        let base = MplsProbeBase::new(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            limits,
            |label_values| {
                encode_tcp_syn(
                    source_mac,
                    destination_mac,
                    label_values,
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    sequence,
                )
            },
        )?;
        Ok(Self {
            base,
            source_port,
            destination_port,
            sequence,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.base.source_mac
    }

    /// Return the selected unicast Ethernet destination
    #[must_use]
    pub const fn destination_mac(&self) -> MacAddress {
        self.base.destination_mac
    }

    /// Borrow the label stack in wire order
    #[must_use]
    pub fn labels(&self) -> &[u32] {
        self.base.labels()
    }

    /// Return the inner IPv4 source
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.base.source_ip
    }

    /// Return the inner IPv4 destination
    #[must_use]
    pub const fn destination_ip(&self) -> Ipv4Addr {
        self.base.destination_ip
    }

    /// Return the TCP source port
    #[must_use]
    pub const fn source_port(&self) -> NonZeroU16 {
        self.source_port
    }

    /// Return the TCP destination port
    #[must_use]
    pub const fn destination_port(&self) -> NonZeroU16 {
        self.destination_port
    }

    /// Return the TCP initial sequence number
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.base.limits
    }

    /// Borrow the exact FCS-free Ethernet frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.base.frame
    }

    /// Send the exact frame once and collect scoped MPLS responses
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<MplsReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.base.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MplsReport, RunError> {
        self.base.run_until(link, cancelled, deadline)
    }
}

/// One minimal IPv4 ICMP Echo Request beneath one or two MPLS labels
#[derive(Clone, Debug)]
pub struct MplsIcmpEchoProbe {
    base: MplsProbeBase,
    identifier: u16,
    sequence: u16,
}

impl MplsIcmpEchoProbe {
    /// Encode one MPLS/IPv4 ICMP Echo Request with no arbitrary payload
    ///
    /// # Errors
    /// Rejects reserved labels, unusable addresses, and encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor keeps each MPLS, IPv4, and ICMP wire field explicit"
    )]
    pub fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        identifier: u16,
        sequence: u16,
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        let base = MplsProbeBase::new(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            limits,
            |label_values| {
                encode_icmp_echo(
                    source_mac,
                    destination_mac,
                    label_values,
                    source_ip,
                    destination_ip,
                    identifier,
                    sequence,
                )
            },
        )?;
        Ok(Self {
            base,
            identifier,
            sequence,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.base.source_mac
    }

    /// Return the selected unicast Ethernet destination
    #[must_use]
    pub const fn destination_mac(&self) -> MacAddress {
        self.base.destination_mac
    }

    /// Borrow the label stack in wire order
    #[must_use]
    pub fn labels(&self) -> &[u32] {
        self.base.labels()
    }

    /// Return the inner IPv4 source
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.base.source_ip
    }

    /// Return the inner IPv4 destination
    #[must_use]
    pub const fn destination_ip(&self) -> Ipv4Addr {
        self.base.destination_ip
    }

    /// Return the ICMP Echo identifier
    #[must_use]
    pub const fn identifier(&self) -> u16 {
        self.identifier
    }

    /// Return the ICMP Echo sequence number
    #[must_use]
    pub const fn sequence(&self) -> u16 {
        self.sequence
    }

    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.base.limits
    }

    /// Borrow the exact FCS-free Ethernet frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.base.frame
    }

    /// Send the exact frame once and collect scoped MPLS responses
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<MplsReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.base.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MplsReport, RunError> {
        self.base.run_until(link, cancelled, deadline)
    }
}

fn label_values(labels: MplsProbeLabels) -> Result<([u32; 2], u8), MplsProbeError> {
    let (values, count) = match labels {
        MplsProbeLabels::Single(value) => ([value, 0], 1_u8),
        MplsProbeLabels::Double { outer, inner } => ([outer, inner], 2_u8),
    };
    if values
        .iter()
        .take(usize::from(count))
        .any(|value| !(MIN_UNRESERVED_LABEL..=MAX_LABEL).contains(value))
    {
        return Err(MplsProbeError::InvalidLabel);
    }
    Ok((values, count))
}

fn validate_addresses(source_ip: Ipv4Addr, destination_ip: Ipv4Addr) -> Result<(), MplsProbeError> {
    if source_ip == destination_ip
        || crate::validate_ipv4_target(source_ip).is_err()
        || crate::validate_ipv4_target(destination_ip).is_err()
    {
        Err(MplsProbeError::InvalidAddress)
    } else {
        Ok(())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder keeps every MPLS, IPv4, UDP, and payload field explicit"
)]
fn encode_udp(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    payload: &[u8; l2_canary::WIRE_LEN],
) -> Result<Vec<u8>, MplsProbeError> {
    let mut udp = [0_u8; UDP_HEADER_LEN + l2_canary::WIRE_LEN];
    udp.get_mut(UDP_HEADER_LEN..)
        .ok_or(MplsProbeError::Length)?
        .copy_from_slice(payload);
    fill_udp_header(
        &mut udp,
        IpAddress::Ipv4(source_ip),
        IpAddress::Ipv4(destination_ip),
        source_port.get(),
        destination_port.get(),
    )
    .ok_or(MplsProbeError::Length)?;
    encode_ipv4_mpls(
        source_mac,
        destination_mac,
        labels,
        source_ip,
        destination_ip,
        IpProtocol::Udp,
        &udp,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder keeps every MPLS, IPv4, and TCP wire field explicit"
)]
fn encode_tcp_syn(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    sequence: u32,
) -> Result<Vec<u8>, MplsProbeError> {
    let mut tcp = [0_u8; TCP_HEADER_LEN];
    // Seed the fixed 20-byte header length before the checked view validates it
    tcp[12] = 0x50;
    let mut packet =
        TcpPacket::new_checked(tcp.as_mut_slice()).map_err(|_| MplsProbeError::Length)?;
    packet.set_src_port(source_port.get());
    packet.set_dst_port(destination_port.get());
    packet.set_seq_number(TcpSeqNumber(i32::from_be_bytes(sequence.to_be_bytes())));
    packet.set_syn(true);
    packet.set_window_len(TCP_WINDOW);
    packet.fill_checksum(
        &IpAddress::Ipv4(source_ip),
        &IpAddress::Ipv4(destination_ip),
    );
    encode_ipv4_mpls(
        source_mac,
        destination_mac,
        labels,
        source_ip,
        destination_ip,
        IpProtocol::Tcp,
        &tcp,
    )
}

fn encode_icmp_echo(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    identifier: u16,
    sequence: u16,
) -> Result<Vec<u8>, MplsProbeError> {
    let mut icmp = [0_u8; ICMP_ECHO_HEADER_LEN];
    let mut packet =
        Icmpv4Packet::new_checked(icmp.as_mut_slice()).map_err(|_| MplsProbeError::Length)?;
    packet.set_msg_type(Icmpv4Message::EchoRequest);
    packet.set_msg_code(0);
    packet.set_echo_ident(identifier);
    packet.set_echo_seq_no(sequence);
    packet.fill_checksum();
    encode_ipv4_mpls(
        source_mac,
        destination_mac,
        labels,
        source_ip,
        destination_ip,
        IpProtocol::Icmp,
        &icmp,
    )
}

fn encode_ipv4_mpls(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    protocol: IpProtocol,
    transport: &[u8],
) -> Result<Vec<u8>, MplsProbeError> {
    let mpls_len = labels.len() * 4;
    let ip_offset = ETHERNET_HEADER_LEN + mpls_len;
    let transport_offset = ip_offset + IPV4_HEADER_LEN;
    let total = transport_offset
        .checked_add(transport.len())
        .ok_or(MplsProbeError::Length)?;
    let mut frame = vec![0_u8; total];
    write_ethernet_header(
        &mut frame,
        destination_mac.bytes(),
        source_mac.bytes(),
        MPLS_ETHER_TYPE,
    )
    .ok_or(MplsProbeError::Length)?;
    for (index, label) in labels.iter().copied().enumerate() {
        let bottom = index + 1 == labels.len();
        let entry = (label << 12) | (u32::from(bottom) << 8) | u32::from(MPLS_TTL);
        let offset = ETHERNET_HEADER_LEN + index * 4;
        frame
            .get_mut(offset..offset + 4)
            .ok_or(MplsProbeError::Length)?
            .copy_from_slice(&entry.to_be_bytes());
    }
    frame
        .get_mut(transport_offset..)
        .ok_or(MplsProbeError::Length)?
        .copy_from_slice(transport);
    fill_ipv4_header(
        frame.get_mut(ip_offset..).ok_or(MplsProbeError::Length)?,
        source_ip,
        destination_ip,
        64,
        protocol,
    )
    .ok_or(MplsProbeError::Length)?;
    Ok(frame)
}
