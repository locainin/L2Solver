//! Finite Router Advertisement Guard assessment frames

use std::{
    fmt,
    net::Ipv6Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::{
    phy::ChecksumCapabilities,
    time::Duration as SmolDuration,
    wire::{
        Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv6Packet, Ipv6Repr, NdiscPrefixInfoFlags,
        NdiscPrefixInformation, NdiscRepr, NdiscRouterFlags, RawHardwareAddress,
    },
};

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{deadline_for, run_cleanup_sequence_until},
};

/// Fixed delay between Router Advertisement Guard assessment frames
pub const RA_GUARD_INTERVAL: Duration = Duration::from_millis(100);

const IPV6_LEN: usize = 40;
const DESTINATION_OPTIONS_LEN: usize = 8;
const RA_LEN: usize = 56;
const STANDARD_FRAME_LEN: usize = 14 + IPV6_LEN + RA_LEN;
const EXTENSION_FRAME_LEN: usize = STANDARD_FRAME_LEN + DESTINATION_OPTIONS_LEN;
const ALL_NODES_MAC: [u8; 6] = [0x33, 0x33, 0, 0, 0, 1];
const ALL_NODES_IP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// Failure to construct a scoped Router Advertisement Guard assessment
#[derive(Debug)]
#[non_exhaustive]
pub enum RaGuardPlanError {
    /// The advertising address must be link-local
    InvalidSource,
    /// The advertised prefix or length is not suitable for SLAAC
    InvalidPrefix,
    /// Preferred lifetime must not exceed valid lifetime
    InvalidLifetime,
    /// Prefix lifetime does not fit the 32-bit wire field
    PrefixLifetimeOverflow,
    /// Router lifetime does not fit the RFC 4861 field
    RouterLifetimeOverflow,
    /// Timeout cannot fit the mandatory inter-frame intervals and withdrawal
    ScheduleExceedsTimeout,
    /// The shared Ethernet encoder rejected a frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for RaGuardPlanError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSource => {
                output.write_str("router advertisement source must be link-local")
            }
            Self::InvalidPrefix => output.write_str("advertised SLAAC prefix is invalid"),
            Self::InvalidLifetime => {
                output.write_str("preferred prefix lifetime exceeds valid lifetime")
            }
            Self::PrefixLifetimeOverflow => {
                output.write_str("prefix lifetime exceeds the 32-bit wire field")
            }
            Self::RouterLifetimeOverflow => {
                output.write_str("router lifetime exceeds the 16-bit wire field")
            }
            Self::ScheduleExceedsTimeout => output
                .write_str("router advertisement guard schedule cannot finish before the timeout"),
            Self::Encode(error) => write!(output, "cannot encode router advertisement: {error}"),
        }
    }
}

impl std::error::Error for RaGuardPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// A valid RA and a valid Destination-Options RA used to assess complete header-chain parsing
#[derive(Clone, Debug)]
pub struct RaGuardAssessment {
    source_mac: MacAddress,
    source_ip: Ipv6Addr,
    prefix: Ipv6Addr,
    prefix_len: u8,
    router_lifetime: Duration,
    valid_lifetime: Duration,
    preferred_lifetime: Duration,
    limits: Limits,
    standard: [u8; STANDARD_FRAME_LEN],
    extension_header: [u8; EXTENSION_FRAME_LEN],
    withdrawal: [u8; STANDARD_FRAME_LEN],
}

impl RaGuardAssessment {
    /// Construct two finite RFC-conforming RA stimuli and a withdrawal frame
    ///
    /// The extension-header form is deliberately not fragmented. RFC 6980 forbids
    /// fragmentation of Neighbor Discovery, so an invalid fragment sequence is not
    /// needed to assess whether a guard follows a valid IPv6 header chain.
    ///
    /// # Errors
    /// Rejects invalid addresses, lifetimes, or encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "the typed RA security profile keeps every state-changing field explicit"
    )]
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv6Addr,
        prefix: Ipv6Addr,
        prefix_len: u8,
        router_lifetime: Duration,
        valid_lifetime: Duration,
        preferred_lifetime: Duration,
        limits: Limits,
    ) -> Result<Self, RaGuardPlanError> {
        if !source_ip.is_unicast_link_local() {
            return Err(RaGuardPlanError::InvalidSource);
        }
        if !(1..=128).contains(&prefix_len) {
            return Err(RaGuardPlanError::InvalidPrefix);
        }
        let host_bits = 128 - u32::from(prefix_len);
        let host_mask = (1_u128 << host_bits) - 1;
        if !crate::wire::usable_non_link_local_ipv6(prefix)
            || u128::from_be_bytes(prefix.octets()) & host_mask != 0
        {
            return Err(RaGuardPlanError::InvalidPrefix);
        }
        if preferred_lifetime > valid_lifetime {
            return Err(RaGuardPlanError::InvalidLifetime);
        }
        if router_lifetime.as_secs() > u64::from(u16::MAX) {
            return Err(RaGuardPlanError::RouterLifetimeOverflow);
        }
        if valid_lifetime.as_secs() > u64::from(u32::MAX) {
            return Err(RaGuardPlanError::PrefixLifetimeOverflow);
        }
        if limits.timeout() <= RA_GUARD_INTERVAL * 2 + crate::session::CLEANUP_SEND_RESERVE {
            return Err(RaGuardPlanError::ScheduleExceedsTimeout);
        }
        // Compute the active RA ICMPv6 payload once for both standard and extension-header frames
        let active_body = ra_payload(
            source_mac,
            source_ip,
            prefix,
            prefix_len,
            router_lifetime,
            valid_lifetime,
            preferred_lifetime,
        );
        let standard = encode_standard(source_mac, source_ip, &active_body)?;
        let extension_header = encode_extension(source_mac, source_ip, &active_body)?;
        // A zero-lifetime advertisement is precomputed so a caller can remove
        // the short-lived test route immediately after collecting evidence.
        let withdrawal_body = ra_payload(
            source_mac,
            source_ip,
            prefix,
            prefix_len,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        );
        let withdrawal = encode_standard(source_mac, source_ip, &withdrawal_body)?;
        Ok(Self {
            source_mac,
            source_ip,
            prefix,
            prefix_len,
            router_lifetime,
            valid_lifetime,
            preferred_lifetime,
            limits,
            standard,
            extension_header,
            withdrawal,
        })
    }

    /// Return the ordinary Router Advertisement stimulus
    #[must_use]
    pub const fn standard_frame(&self) -> &[u8] {
        &self.standard
    }

    /// Return the valid Destination-Options Router Advertisement stimulus
    #[must_use]
    pub const fn extension_header_frame(&self) -> &[u8] {
        &self.extension_header
    }

    /// Return the zero-lifetime cleanup advertisement
    #[must_use]
    pub const fn withdrawal_frame(&self) -> &[u8] {
        &self.withdrawal
    }

    /// Return the selected source MAC
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected link-local router address
    #[must_use]
    pub const fn source_ip(&self) -> Ipv6Addr {
        self.source_ip
    }

    /// Return the advertised prefix
    #[must_use]
    pub const fn prefix(&self) -> Ipv6Addr {
        self.prefix
    }

    /// Return the advertised prefix length
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Return the advertised router lifetime
    #[must_use]
    pub const fn router_lifetime(&self) -> Duration {
        self.router_lifetime
    }

    /// Return the advertised valid prefix lifetime
    #[must_use]
    pub const fn valid_lifetime(&self) -> Duration {
        self.valid_lifetime
    }

    /// Return the advertised preferred prefix lifetime
    #[must_use]
    pub const fn preferred_lifetime(&self) -> Duration {
        self.preferred_lifetime
    }

    /// Return the admitted assessment limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Send the standard, extension-header, and mandatory withdrawal sequence
    ///
    /// # Errors
    /// Returns a bounded transport, accounting, or deadline error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RunSummary, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Send the complete sequence under one shared absolute deadline
    ///
    /// # Errors
    /// Returns a bounded transport, accounting, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        run_cleanup_sequence_until(
            link,
            &[self.standard.as_slice(), self.extension_header.as_slice()],
            self.withdrawal.as_slice(),
            RA_GUARD_INTERVAL,
            self.limits,
            cancelled,
            deadline,
        )
    }
}

fn ra_payload(
    source_mac: MacAddress,
    source_ip: Ipv6Addr,
    prefix: Ipv6Addr,
    prefix_len: u8,
    router_lifetime: Duration,
    valid_lifetime: Duration,
    preferred_lifetime: Duration,
) -> [u8; RA_LEN] {
    let repr = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
        hop_limit: 64,
        flags: NdiscRouterFlags::empty(),
        router_lifetime: SmolDuration::from_secs(router_lifetime.as_secs()),
        reachable_time: SmolDuration::ZERO,
        retrans_time: SmolDuration::ZERO,
        lladdr: Some(RawHardwareAddress::from_bytes(source_mac.as_bytes())),
        mtu: None,
        prefix_info: Some(NdiscPrefixInformation {
            prefix_len,
            flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
            valid_lifetime: SmolDuration::from_secs(valid_lifetime.as_secs()),
            preferred_lifetime: SmolDuration::from_secs(preferred_lifetime.as_secs()),
            prefix,
        }),
    });
    let mut body = [0_u8; RA_LEN];
    let mut packet = Icmpv6Packet::new_unchecked(&mut body[..]);
    repr.emit(
        &source_ip,
        &ALL_NODES_IP,
        &mut packet,
        &ChecksumCapabilities::default(),
    );
    body
}

fn encode_standard(
    source_mac: MacAddress,
    source_ip: Ipv6Addr,
    body: &[u8; RA_LEN],
) -> Result<[u8; STANDARD_FRAME_LEN], RaGuardPlanError> {
    let header = Ipv6Repr {
        src_addr: source_ip,
        dst_addr: ALL_NODES_IP,
        next_header: IpProtocol::Icmpv6,
        payload_len: RA_LEN,
        hop_limit: 255,
    };
    let mut payload = [0_u8; IPV6_LEN + RA_LEN];
    let mut ipv6 = Ipv6Packet::new_unchecked(&mut payload[..]);
    header.emit(&mut ipv6);
    ipv6.payload_mut().copy_from_slice(body);
    ethernet(source_mac, &payload)
}

fn encode_extension(
    source_mac: MacAddress,
    source_ip: Ipv6Addr,
    body: &[u8; RA_LEN],
) -> Result<[u8; EXTENSION_FRAME_LEN], RaGuardPlanError> {
    let header = Ipv6Repr {
        src_addr: source_ip,
        dst_addr: ALL_NODES_IP,
        next_header: IpProtocol::Ipv6Opts,
        payload_len: DESTINATION_OPTIONS_LEN + RA_LEN,
        hop_limit: 255,
    };
    let mut payload = [0_u8; IPV6_LEN + DESTINATION_OPTIONS_LEN + RA_LEN];
    let mut ipv6 = Ipv6Packet::new_unchecked(&mut payload[..]);
    header.emit(&mut ipv6);
    let extension = ipv6.payload_mut();
    let (options, icmp) = extension.split_at_mut(DESTINATION_OPTIONS_LEN);
    // Next Header = ICMPv6, Hdr Ext Len = 0, PadN option fills the header.
    options.copy_from_slice(&[58, 0, 1, 4, 0, 0, 0, 0]);
    icmp.copy_from_slice(body);
    ethernet(source_mac, &payload)
}

fn ethernet<const N: usize>(
    source_mac: MacAddress,
    payload: &[u8],
) -> Result<[u8; N], RaGuardPlanError> {
    let frame = EthernetFrame {
        destination: ALL_NODES_MAC,
        source: source_mac.bytes(),
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(0x86dd),
        payload,
        padding: &[],
    };
    let mut bytes = [0_u8; N];
    l2_core::encode(&frame, &mut bytes).map_err(RaGuardPlanError::Encode)?;
    Ok(bytes)
}
