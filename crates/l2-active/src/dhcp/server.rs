//! One finite, explicitly authorized DHCP server assessment exchange

use std::{fmt, net::Ipv4Addr, num::NonZeroU32, sync::atomic::AtomicBool, time::Instant};

use l2_capture::CapturedFrame;
use l2_core::FrameField;
use l2_core::MacAddress;
use smoltcp::wire::{
    ArpHardware, DhcpMessageType, DhcpOpCode, DhcpOption, DhcpPacket, DhcpRepr, EthernetAddress,
    IpAddress, IpProtocol, Ipv4Packet, UdpPacket,
};

use crate::{
    ActiveLink, Limits, RunError, RunSummary, session,
    wire::{
        ETHERNET_HEADER_LEN, IPV4_ETHER_TYPE, IPV4_HEADER_LEN, UDP_HEADER_LEN, fill_ipv4_header,
        fill_udp_header, write_ethernet_header,
    },
};

const DHCP_RENEW_OPTION: u8 = 58;
const DHCP_DOMAIN_OPTION: u8 = 15;
const DHCP_DNS_OPTION: u8 = 6;
const MAX_DOMAIN_LEN: usize = 63;

/// An authorized finite DHCP server exchange could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum DhcpRogueServerError {
    /// Server and client identities are not distinct usable unicast endpoints
    InvalidScope,
    /// Lease addresses, subnet, or durations are inconsistent
    InvalidLease,
    /// The advertised domain is empty, malformed, or exceeds the fixed bound
    InvalidDomain,
    /// Bounded storage could not be reserved
    Allocation,
    /// A fixed server response could not be encoded
    Encoding,
}

impl fmt::Display for DhcpRogueServerError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScope => output.write_str(
                "DHCP server assessment requires distinct usable server and client identities",
            ),
            Self::InvalidLease => output.write_str(
                "DHCP server assessment lease addresses, subnet, and durations must be consistent",
            ),
            Self::InvalidDomain => output.write_str(
                "DHCP server assessment domain must be 1 through 63 bytes of valid ASCII labels",
            ),
            Self::Allocation => output.write_str("cannot reserve DHCP server assessment storage"),
            Self::Encoding => output.write_str("cannot encode DHCP server assessment response"),
        }
    }
}

impl std::error::Error for DhcpRogueServerError {}

/// Exact server and client identities authorized for one exchange
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpServerScope {
    server_mac: MacAddress,
    server_ip: Ipv4Addr,
    client_mac: MacAddress,
    transaction: NonZeroU32,
}

impl DhcpServerScope {
    /// Admit one server identity and one expected client transaction
    ///
    /// # Errors
    /// Rejects identical Ethernet identities or an unusable server address
    pub fn new(
        server_mac: MacAddress,
        server_ip: Ipv4Addr,
        client_mac: MacAddress,
        transaction: NonZeroU32,
    ) -> Result<Self, DhcpRogueServerError> {
        if server_mac == client_mac || crate::validate_ipv4_target(server_ip).is_err() {
            return Err(DhcpRogueServerError::InvalidScope);
        }
        Ok(Self {
            server_mac,
            server_ip,
            client_mac,
            transaction,
        })
    }

    /// Return the server Ethernet source used by fixed responses
    #[must_use]
    pub const fn server_mac(self) -> MacAddress {
        self.server_mac
    }

    /// Return the server identifier and IPv4 source
    #[must_use]
    pub const fn server_ip(self) -> Ipv4Addr {
        self.server_ip
    }

    /// Return the only client Ethernet identity admitted by this exchange
    #[must_use]
    pub const fn client_mac(self) -> MacAddress {
        self.client_mac
    }

    /// Return the only client transaction admitted by this exchange
    #[must_use]
    pub const fn transaction(self) -> NonZeroU32 {
        self.transaction
    }
}

/// Fixed configuration offered to the authorized client
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhcpServerLease {
    address: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    router: Ipv4Addr,
    dns_server: Ipv4Addr,
    lease_seconds: u32,
    renew_seconds: u32,
    domain: String,
}

impl DhcpServerLease {
    /// Admit one fixed lease without creating an address pool
    ///
    /// # Errors
    /// Rejects unusable addresses, a non-contiguous mask, invalid durations, or an invalid domain
    pub fn new(
        address: Ipv4Addr,
        subnet_mask: Ipv4Addr,
        router: Ipv4Addr,
        dns_server: Ipv4Addr,
        lease_seconds: u32,
        renew_seconds: u32,
        domain: &str,
    ) -> Result<Self, DhcpRogueServerError> {
        if crate::validate_ipv4_target(address).is_err()
            || crate::validate_ipv4_target(router).is_err()
            || crate::validate_ipv4_target(dns_server).is_err()
            || !usable_subnet_mask(subnet_mask)
            || lease_seconds == 0
            || renew_seconds == 0
            || renew_seconds >= lease_seconds
        {
            return Err(DhcpRogueServerError::InvalidLease);
        }
        if !valid_domain(domain) {
            return Err(DhcpRogueServerError::InvalidDomain);
        }
        let mut retained_domain = String::new();
        retained_domain
            .try_reserve_exact(domain.len())
            .map_err(|_| DhcpRogueServerError::Allocation)?;
        retained_domain.push_str(domain);
        Ok(Self {
            address,
            subnet_mask,
            router,
            dns_server,
            lease_seconds,
            renew_seconds,
            domain: retained_domain,
        })
    }

    /// Return the single IPv4 address offered by this assessment
    #[must_use]
    pub const fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Return the advertised contiguous subnet mask
    #[must_use]
    pub const fn subnet_mask(&self) -> Ipv4Addr {
        self.subnet_mask
    }

    /// Return the advertised default router
    #[must_use]
    pub const fn router(&self) -> Ipv4Addr {
        self.router
    }

    /// Return the advertised DNS server
    #[must_use]
    pub const fn dns_server(&self) -> Ipv4Addr {
        self.dns_server
    }

    /// Return the advertised lease duration in seconds
    #[must_use]
    pub const fn lease_seconds(&self) -> u32 {
        self.lease_seconds
    }

    /// Return the advertised renewal interval in seconds
    #[must_use]
    pub const fn renew_seconds(&self) -> u32 {
        self.renew_seconds
    }

    /// Return the advertised ASCII domain
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

/// Typed terminal response for the one matching DHCPREQUEST
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhcpServerFinalResponse {
    /// Confirm the single offered lease
    Ack,
    /// Reject the single matching request without advertising lease configuration
    Nak,
}

/// Furthest phase reached by a finite server assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhcpRogueServerOutcome {
    /// No exactly correlated DHCPDISCOVER arrived
    NoDiscover,
    /// A discover arrived, but the fixed offer was not accepted by the link
    OfferNotSent,
    /// The offer was submitted, but no exactly correlated DHCPREQUEST arrived
    NoRequest,
    /// A request arrived, but the configured terminal response was not accepted by the link
    FinalResponseNotSent,
    /// The configured DHCPACK was accepted by the link
    Acknowledged,
    /// The configured DHCPNAK was accepted by the link
    Rejected,
}

/// Packet-backed phase evidence for one bounded server exchange
#[derive(Debug)]
pub struct DhcpRogueServerReport {
    outcome: DhcpRogueServerOutcome,
    discovery: RunSummary,
    offer: Option<RunSummary>,
    request: Option<RunSummary>,
    final_response: Option<RunSummary>,
    discover_frame: Option<CapturedFrame>,
    request_frame: Option<CapturedFrame>,
}

impl DhcpRogueServerReport {
    /// Return the furthest completed exchange phase
    #[must_use]
    pub const fn outcome(&self) -> DhcpRogueServerOutcome {
        self.outcome
    }

    /// Return accounting for the bounded discovery wait
    #[must_use]
    pub const fn discovery(&self) -> &RunSummary {
        &self.discovery
    }

    /// Return accounting for the offer submission when a discover matched
    #[must_use]
    pub const fn offer(&self) -> Option<&RunSummary> {
        self.offer.as_ref()
    }

    /// Return accounting for the bounded request wait when the offer was submitted
    #[must_use]
    pub const fn request(&self) -> Option<&RunSummary> {
        self.request.as_ref()
    }

    /// Return accounting for the configured ACK or NAK submission
    #[must_use]
    pub const fn final_response(&self) -> Option<&RunSummary> {
        self.final_response.as_ref()
    }

    /// Borrow the exact correlated DHCPDISCOVER evidence
    #[must_use]
    pub const fn discover_frame(&self) -> Option<&CapturedFrame> {
        self.discover_frame.as_ref()
    }

    /// Borrow the exact correlated DHCPREQUEST evidence
    #[must_use]
    pub const fn request_frame(&self) -> Option<&CapturedFrame> {
        self.request_frame.as_ref()
    }
}

/// One fixed OFFER followed by one typed ACK or NAK for one authorized transaction
#[derive(Clone, Debug)]
pub struct DhcpRogueServerProbe {
    scope: DhcpServerScope,
    lease: DhcpServerLease,
    final_response: DhcpServerFinalResponse,
    limits: Limits,
    offer_frame: Vec<u8>,
    ack_frame: Vec<u8>,
    nak_frame: Vec<u8>,
}

impl DhcpRogueServerProbe {
    /// Prepare every possible response before any link is opened
    ///
    /// # Errors
    /// Rejects lease endpoints outside the server subnet or allocation and encoding failures
    pub fn new(
        scope: DhcpServerScope,
        lease: DhcpServerLease,
        final_response: DhcpServerFinalResponse,
        limits: Limits,
    ) -> Result<Self, DhcpRogueServerError> {
        if !lease_matches_scope(scope, &lease) {
            return Err(DhcpRogueServerError::InvalidLease);
        }
        let offer_frame = encode_reply(scope, &lease, DhcpMessageType::Offer)?;
        let ack_frame = encode_reply(scope, &lease, DhcpMessageType::Ack)?;
        let nak_frame = encode_reply(scope, &lease, DhcpMessageType::Nak)?;
        Ok(Self {
            scope,
            lease,
            final_response,
            limits,
            offer_frame,
            ack_frame,
            nak_frame,
        })
    }

    /// Return the admitted server and client identities
    #[must_use]
    pub const fn scope(&self) -> DhcpServerScope {
        self.scope
    }

    /// Return the single offered lease configuration
    #[must_use]
    pub const fn lease(&self) -> &DhcpServerLease {
        &self.lease
    }

    /// Return the configured terminal response
    #[must_use]
    pub const fn final_response(&self) -> DhcpServerFinalResponse {
        self.final_response
    }

    /// Return the admitted time and capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact fixed DHCPOFFER frame
    #[must_use]
    pub fn offer_frame(&self) -> &[u8] {
        &self.offer_frame
    }

    /// Borrow the exact fixed DHCPACK frame
    #[must_use]
    pub fn ack_frame(&self) -> &[u8] {
        &self.ack_frame
    }

    /// Borrow the exact fixed DHCPNAK frame
    #[must_use]
    pub fn nak_frame(&self) -> &[u8] {
        &self.nak_frame
    }

    /// Run the finite exchange under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the exchange begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DhcpRogueServerReport, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Run both receive phases and at most two sends under one absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the exchange begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DhcpRogueServerReport, RunError> {
        // Clamp once at entry so all exchange phases share one admitted timeout ceiling
        let deadline = deadline.min(session::deadline_for(self.limits)?);
        let (discovery, discover_frame) = self.listen_for(
            link,
            self.limits,
            cancelled,
            deadline,
            DhcpMessageType::Discover,
        )?;
        if discover_frame.is_none() {
            return Ok(DhcpRogueServerReport {
                outcome: DhcpRogueServerOutcome::NoDiscover,
                discovery,
                offer: None,
                request: None,
                final_response: None,
                discover_frame,
                request_frame: None,
            });
        }

        // Keep socket acceptance separate from captured client behavior in the final report
        let offer =
            session::send_only_until(link, self.offer_frame(), self.limits, cancelled, deadline)?;
        if offer.sent_packets() != 1 {
            return Ok(DhcpRogueServerReport {
                outcome: DhcpRogueServerOutcome::OfferNotSent,
                discovery,
                offer: Some(offer),
                request: None,
                final_response: None,
                discover_frame,
                request_frame: None,
            });
        }

        let (request, request_frame) =
            self.listen_for_request(link, &discovery, &offer, cancelled, deadline)?;
        if request_frame.is_none() {
            return Ok(DhcpRogueServerReport {
                outcome: DhcpRogueServerOutcome::NoRequest,
                discovery,
                offer: Some(offer),
                request: Some(request),
                final_response: None,
                discover_frame,
                request_frame,
            });
        }

        let terminal = match self.final_response {
            DhcpServerFinalResponse::Ack => self.ack_frame(),
            DhcpServerFinalResponse::Nak => self.nak_frame(),
        };
        let final_summary =
            session::send_only_until(link, terminal, self.limits, cancelled, deadline)?;
        let outcome = if final_summary.sent_packets() == 1 {
            match self.final_response {
                DhcpServerFinalResponse::Ack => DhcpRogueServerOutcome::Acknowledged,
                DhcpServerFinalResponse::Nak => DhcpRogueServerOutcome::Rejected,
            }
        } else {
            DhcpRogueServerOutcome::FinalResponseNotSent
        };
        Ok(DhcpRogueServerReport {
            outcome,
            discovery,
            offer: Some(offer),
            request: Some(request),
            final_response: Some(final_summary),
            discover_frame,
            request_frame,
        })
    }

    fn listen_for_request(
        &self,
        link: &mut impl ActiveLink,
        discovery: &RunSummary,
        offer: &RunSummary,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<(RunSummary, Option<CapturedFrame>), RunError> {
        // Refuse to proceed with an unbounded Request phase when pre-send accounting is unavailable
        let Some(offer_pre_send) = offer.pre_send_usage() else {
            return Ok((
                session::exhausted_listen(link, crate::StopReason::AccountingUnavailable),
                None,
            ));
        };
        // Carry the remaining shared capture budget into the Request phase instead of resetting Limits
        let used_packets = discovery
            .received_packets()
            .saturating_add(offer_pre_send.packets());
        let used_bytes = discovery
            .received_bytes()
            .saturating_add(offer_pre_send.bytes());
        let remaining_packets = self
            .limits
            .max_received_packets()
            .saturating_sub(used_packets);
        let remaining_bytes = self.limits.max_received_bytes().saturating_sub(used_bytes);
        if remaining_packets == 0 {
            return Ok((
                session::exhausted_listen(link, crate::StopReason::PacketLimit),
                None,
            ));
        }
        if remaining_bytes == 0 {
            return Ok((
                session::exhausted_listen(link, crate::StopReason::ByteLimit),
                None,
            ));
        }
        let request_limits = Limits::new(self.limits.timeout(), remaining_packets, remaining_bytes)
            .unwrap_or(self.limits);
        self.listen_for(
            link,
            request_limits,
            cancelled,
            deadline,
            DhcpMessageType::Request,
        )
    }

    fn listen_for(
        &self,
        link: &mut impl ActiveLink,
        limits: Limits,
        cancelled: &AtomicBool,
        deadline: Instant,
        expected: DhcpMessageType,
    ) -> Result<(RunSummary, Option<CapturedFrame>), RunError> {
        let mut matched = None;
        let summary = session::run_listen_until(link, limits, cancelled, deadline, |captured| {
            if client_message(captured.bytes(), self.scope, &self.lease, expected) {
                matched = Some(captured);
                true
            } else {
                false
            }
        })?;
        Ok((summary, matched))
    }
}

fn client_message(
    frame: &[u8],
    scope: DhcpServerScope,
    lease: &DhcpServerLease,
    expected: DhcpMessageType,
) -> bool {
    let Ok(ethernet) = l2_core::decode(frame) else {
        return false;
    };
    if ethernet.field != FrameField::EtherType(0x0800)
        || !ethernet.vlan_tags.is_empty()
        || ethernet.source != scope.client_mac.bytes()
        || (ethernet.destination != [0xff; 6] && ethernet.destination != scope.server_mac.bytes())
    {
        return false;
    }
    let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload) else {
        return false;
    };
    if ip.version() != 4
        || ip.next_header() != IpProtocol::Udp
        || usize::from(ip.total_len()) != ethernet.payload.len()
        || !ip.verify_checksum()
        || ip.src_addr() != Ipv4Addr::UNSPECIFIED
        || ip.dst_addr() != Ipv4Addr::BROADCAST
        || ip.more_frags()
        || ip.frag_offset() != 0
        || ethernet
            .payload
            .get(6)
            .is_none_or(|flags| flags & 0x80 != 0)
    {
        return false;
    }
    let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
        return false;
    };
    if udp.src_port() != 68
        || udp.dst_port() != 67
        || usize::from(udp.len()) != ip.payload().len()
        || (udp.checksum() != 0
            && !udp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
            ))
    {
        return false;
    }
    let Ok(packet) = DhcpPacket::new_checked(udp.payload()) else {
        return false;
    };
    if packet.opcode() != DhcpOpCode::Request
        || packet.hardware_type() != ArpHardware::Ethernet
        || packet.hardware_len() != 6
        || packet.magic_number() != 0x6382_5363
    {
        return false;
    }
    let Ok(representation) = DhcpRepr::parse(&packet) else {
        return false;
    };
    if representation.message_type != expected
        || representation.transaction_id != scope.transaction.get()
        || representation.secs != 0
        || representation.client_hardware_address.0 != scope.client_mac.bytes()
        || representation.client_ip != Ipv4Addr::UNSPECIFIED
        || representation.relay_agent_ip != Ipv4Addr::UNSPECIFIED
        || !representation.broadcast
        || representation
            .client_identifier
            .is_some_and(|identity| identity.0 != scope.client_mac.bytes())
    {
        return false;
    }
    match expected {
        DhcpMessageType::Discover => representation.server_identifier.is_none(),
        DhcpMessageType::Request => {
            representation.requested_ip == Some(lease.address)
                && representation.server_identifier == Some(scope.server_ip)
        }
        _ => false,
    }
}

fn encode_reply(
    scope: DhcpServerScope,
    lease: &DhcpServerLease,
    message_type: DhcpMessageType,
) -> Result<Vec<u8>, DhcpRogueServerError> {
    let configured = message_type != DhcpMessageType::Nak;
    let renew = lease.renew_seconds.to_be_bytes();
    let dns = lease.dns_server.octets();
    let option_storage = [
        DhcpOption {
            kind: DHCP_RENEW_OPTION,
            data: &renew,
        },
        DhcpOption {
            kind: DHCP_DNS_OPTION,
            data: &dns,
        },
        DhcpOption {
            kind: DHCP_DOMAIN_OPTION,
            data: lease.domain.as_bytes(),
        },
    ];
    let additional = if configured {
        option_storage.as_slice()
    } else {
        &[]
    };
    let your_ip = if configured {
        lease.address
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let server_ip = if configured {
        scope.server_ip
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let representation = DhcpRepr {
        message_type,
        transaction_id: scope.transaction.get(),
        secs: 0,
        client_hardware_address: EthernetAddress(scope.client_mac.bytes()),
        client_ip: Ipv4Addr::UNSPECIFIED,
        your_ip,
        server_ip,
        router: configured.then_some(lease.router),
        subnet_mask: configured.then_some(lease.subnet_mask),
        relay_agent_ip: Ipv4Addr::UNSPECIFIED,
        broadcast: true,
        requested_ip: None,
        client_identifier: None,
        server_identifier: Some(scope.server_ip),
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: configured.then_some(lease.lease_seconds),
        renew_duration: None,
        rebind_duration: None,
        additional_options: additional,
    };
    emit_server_frame(scope, &representation)
}

fn emit_server_frame(
    scope: DhcpServerScope,
    representation: &DhcpRepr<'_>,
) -> Result<Vec<u8>, DhcpRogueServerError> {
    // Emit Ethernet, IPv4, UDP, and DHCP headers directly into one fallibly reserved buffer
    let udp_offset = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
    let dhcp_offset = udp_offset + UDP_HEADER_LEN;
    let frame_len = dhcp_offset
        .checked_add(representation.buffer_len())
        .ok_or(DhcpRogueServerError::Encoding)?;
    let mut frame = zeroed(frame_len)?;
    write_ethernet_header(
        &mut frame,
        [0xff; 6],
        scope.server_mac.bytes(),
        IPV4_ETHER_TYPE,
    )
    .ok_or(DhcpRogueServerError::Encoding)?;
    let dhcp_slice = frame
        .get_mut(dhcp_offset..)
        .ok_or(DhcpRogueServerError::Encoding)?;
    let mut dhcp_packet =
        DhcpPacket::new_checked(dhcp_slice).map_err(|_| DhcpRogueServerError::Encoding)?;
    representation
        .emit(&mut dhcp_packet)
        .map_err(|_| DhcpRogueServerError::Encoding)?;
    fill_udp_header(
        frame
            .get_mut(udp_offset..)
            .ok_or(DhcpRogueServerError::Encoding)?,
        IpAddress::Ipv4(scope.server_ip),
        IpAddress::Ipv4(Ipv4Addr::BROADCAST),
        67,
        68,
    )
    .ok_or(DhcpRogueServerError::Encoding)?;
    fill_ipv4_header(
        frame
            .get_mut(ETHERNET_HEADER_LEN..)
            .ok_or(DhcpRogueServerError::Encoding)?,
        scope.server_ip,
        Ipv4Addr::BROADCAST,
        64,
        IpProtocol::Udp,
    )
    .ok_or(DhcpRogueServerError::Encoding)?;
    Ok(frame)
}

fn zeroed(length: usize) -> Result<Vec<u8>, DhcpRogueServerError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| DhcpRogueServerError::Allocation)?;
    bytes.resize(length, 0);
    Ok(bytes)
}

fn usable_subnet_mask(mask: Ipv4Addr) -> bool {
    let value = u32::from(mask);
    let prefix = value.leading_ones();
    (1..=30).contains(&prefix) && value == u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
}

fn lease_matches_scope(scope: DhcpServerScope, lease: &DhcpServerLease) -> bool {
    let mask = u32::from(lease.subnet_mask);
    let network = u32::from(scope.server_ip) & mask;
    let broadcast = network | !mask;
    let address = u32::from(lease.address);
    let server = u32::from(scope.server_ip);
    let router = u32::from(lease.router);
    address != server
        && [address, server, router].into_iter().all(|candidate| {
            candidate & mask == network && candidate != network && candidate != broadcast
        })
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= MAX_DOMAIN_LEN
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_DOMAIN_LEN
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        })
}
