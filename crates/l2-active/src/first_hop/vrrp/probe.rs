//! Bounded typed `VRRPv3` IPv4 and IPv6 advertisement assessment

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_codecs::{
    IpFamily,
    checksum::{
        VrrpChecksumScope, ipv6_pseudo_checksum, ones_complement_checksum, verify_vrrp_v3_checksum,
    },
};
use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet};

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{deadline_for, run_burst_until},
    wire::{encode_ipv4_frame, encode_ipv6_frame},
};

const VRRP_PROTOCOL: u8 = 112;
const VRRP_HEADER_LEN: usize = 8;
const MAX_ADDRESSES: usize = 16;
const MAX_SENDS: u8 = 8;
const IPV4_DESTINATION: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
const IPV6_DESTINATION: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);
const IPV4_DESTINATION_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 0x12];
const IPV6_DESTINATION_MAC: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x12];

/// A typed VRRP advertisement could not be prepared
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VrrpProbeError {
    /// The source or virtual-address scope is not usable for the selected family
    InvalidAddress,
    /// The address count, advertisement interval, send count, or schedule is invalid
    InvalidProfile,
    /// The Ethernet or IP frame could not be represented
    Encode,
}

impl fmt::Display for VrrpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => output.write_str("invalid VRRPv3 source or virtual address"),
            Self::InvalidProfile => {
                output.write_str("invalid bounded VRRPv3 advertisement profile")
            }
            Self::Encode => output.write_str("cannot encode VRRPv3 advertisement"),
        }
    }
}

impl std::error::Error for VrrpProbeError {}

#[derive(Clone, Debug)]
enum Family {
    Ipv4 {
        source: Ipv4Addr,
        addresses: Vec<Ipv4Addr>,
    },
    Ipv6 {
        source: Ipv6Addr,
        addresses: Vec<Ipv6Addr>,
    },
}

/// One finite typed `VRRPv3` advertisement sequence
#[derive(Clone, Debug)]
pub struct VrrpV3Probe {
    family: Family,
    vrid: NonZeroU8,
    priority: u8,
    interval_centiseconds: NonZeroU16,
    repetitions: NonZeroU8,
    send_interval: Duration,
    limits: Limits,
    source_mac: MacAddress,
    frame: Vec<u8>,
}

/// Packet-backed observations from one bounded VRRP assessment
#[derive(Debug)]
pub struct VrrpProbeReport {
    peer_advertisements: u32,
    summary: RunSummary,
}

impl VrrpProbeReport {
    /// Return the number of checksum-valid advertisements for the selected VRID from another IP
    #[must_use]
    pub const fn peer_advertisements(&self) -> u32 {
        self.peer_advertisements
    }

    /// Borrow transmission, capture, loss, and termination accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

impl VrrpV3Probe {
    /// Build an IPv4 `VRRPv3` advertisement sequence with the canonical virtual-router MAC
    ///
    /// # Errors
    /// Rejects unusable or duplicate addresses, empty/oversized lists, and schedules that exceed
    /// the admitted timeout
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor validates every typed VRRP profile field"
    )]
    pub fn ipv4(
        source: Ipv4Addr,
        vrid: NonZeroU8,
        priority: u8,
        interval_centiseconds: NonZeroU16,
        addresses: &[Ipv4Addr],
        repetitions: NonZeroU8,
        send_interval: Duration,
        limits: Limits,
    ) -> Result<Self, VrrpProbeError> {
        if crate::validate_ipv4_target(source).is_err()
            || addresses
                .iter()
                .any(|address| *address == source || crate::validate_ipv4_target(*address).is_err())
            || !unique(addresses)
        {
            return Err(VrrpProbeError::InvalidAddress);
        }
        Self::build(
            Family::Ipv4 {
                source,
                addresses: addresses.to_vec(),
            },
            vrid,
            priority,
            interval_centiseconds,
            repetitions,
            send_interval,
            limits,
        )
    }

    /// Build an IPv6 `VRRPv3` advertisement sequence with the canonical virtual-router MAC
    ///
    /// # Errors
    /// Rejects non-link-local sources, unusable or duplicate virtual addresses, and invalid schedules
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor validates every typed VRRP profile field"
    )]
    pub fn ipv6(
        source: Ipv6Addr,
        vrid: NonZeroU8,
        priority: u8,
        interval_centiseconds: NonZeroU16,
        addresses: &[Ipv6Addr],
        repetitions: NonZeroU8,
        send_interval: Duration,
        limits: Limits,
    ) -> Result<Self, VrrpProbeError> {
        if !source.is_unicast_link_local()
            || addresses.iter().any(|address| {
                *address == source
                    || address.is_unspecified()
                    || address.is_loopback()
                    || address.is_multicast()
            })
            || !unique(addresses)
        {
            return Err(VrrpProbeError::InvalidAddress);
        }
        Self::build(
            Family::Ipv6 {
                source,
                addresses: addresses.to_vec(),
            },
            vrid,
            priority,
            interval_centiseconds,
            repetitions,
            send_interval,
            limits,
        )
    }

    fn build(
        family: Family,
        vrid: NonZeroU8,
        priority: u8,
        interval_centiseconds: NonZeroU16,
        repetitions: NonZeroU8,
        send_interval: Duration,
        limits: Limits,
    ) -> Result<Self, VrrpProbeError> {
        let count = match &family {
            Family::Ipv4 { addresses, .. } => addresses.len(),
            Family::Ipv6 { addresses, .. } => addresses.len(),
        };
        if count == 0
            || count > MAX_ADDRESSES
            || interval_centiseconds.get() > 0x0fff
            || repetitions.get() > MAX_SENDS
            || send_interval < Duration::from_millis(10)
            || !send_interval.subsec_nanos().is_multiple_of(1_000_000)
            || !crate::wire::fits_burst_timeout(repetitions.get(), send_interval, limits.timeout())
        {
            return Err(VrrpProbeError::InvalidProfile);
        }
        let source_mac = virtual_mac(vrid, matches!(family, Family::Ipv6 { .. }))?;
        let frame = encode(&family, vrid, priority, interval_centiseconds, source_mac)?;
        Ok(Self {
            family,
            vrid,
            priority,
            interval_centiseconds,
            repetitions,
            send_interval,
            limits,
            source_mac,
            frame,
        })
    }

    /// Borrow the exact FCS-free frame admitted for every send
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the selected virtual-router identifier
    #[must_use]
    pub const fn vrid(&self) -> NonZeroU8 {
        self.vrid
    }

    /// Return the claimed election priority
    #[must_use]
    pub const fn priority(&self) -> u8 {
        self.priority
    }

    /// Return the advertised interval in centiseconds
    #[must_use]
    pub const fn interval_centiseconds(&self) -> NonZeroU16 {
        self.interval_centiseconds
    }

    /// Return the canonical virtual-router Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Borrow the IPv4 source and virtual-address list when this is an IPv4 profile
    #[must_use]
    pub fn ipv4_scope(&self) -> Option<(Ipv4Addr, &[Ipv4Addr])> {
        match &self.family {
            Family::Ipv4 { source, addresses } => Some((*source, addresses)),
            Family::Ipv6 { .. } => None,
        }
    }

    /// Borrow the IPv6 source and virtual-address list when this is an IPv6 profile
    #[must_use]
    pub fn ipv6_scope(&self) -> Option<(Ipv6Addr, &[Ipv6Addr])> {
        match &self.family {
            Family::Ipv4 { .. } => None,
            Family::Ipv6 { source, addresses } => Some((*source, addresses)),
        }
    }

    /// Return the finite send count
    #[must_use]
    pub const fn repetitions(&self) -> NonZeroU8 {
        self.repetitions
    }

    /// Return the enforced delay between advertisements
    #[must_use]
    pub const fn send_interval(&self) -> Duration {
        self.send_interval
    }

    /// Return the finite operation budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Transmit the finite sequence and count checksum-valid peer advertisements
    ///
    /// # Errors
    /// Returns an allocation, transport, accounting, or deadline error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<VrrpProbeReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run the finite sequence under one shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation, transport, accounting, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<VrrpProbeReport, RunError> {
        let mut peer_advertisements = 0_u32;
        let summary = run_burst_until(
            link,
            self.frame(),
            self.repetitions,
            self.send_interval,
            self.limits,
            cancelled,
            deadline,
            |frame| {
                if self.peer_advertisement(frame.bytes()) {
                    peer_advertisements = peer_advertisements.saturating_add(1);
                }
                false
            },
        )?;
        Ok(VrrpProbeReport {
            peer_advertisements,
            summary,
        })
    }

    fn peer_advertisement(&self, bytes: &[u8]) -> bool {
        if bytes == self.frame {
            return false;
        }
        let Ok(ethernet) = l2_core::decode(bytes) else {
            return false;
        };
        match &self.family {
            Family::Ipv4 { source, .. } => peer_v4(&ethernet, self.vrid, *source),
            Family::Ipv6 { source, .. } => peer_v6(&ethernet, self.vrid, *source),
        }
    }
}

fn virtual_mac(vrid: NonZeroU8, ipv6: bool) -> Result<MacAddress, VrrpProbeError> {
    MacAddress::new([0, 0, 0x5e, 0, u8::from(ipv6) + 1, vrid.get()])
        .map_err(|_| VrrpProbeError::Encode)
}

fn encode(
    family: &Family,
    vrid: NonZeroU8,
    priority: u8,
    interval: NonZeroU16,
    source_mac: MacAddress,
) -> Result<Vec<u8>, VrrpProbeError> {
    let (width, count) = match family {
        Family::Ipv4 { addresses, .. } => (4, addresses.len()),
        Family::Ipv6 { addresses, .. } => (16, addresses.len()),
    };
    let mut message = vec![0_u8; VRRP_HEADER_LEN + width * count];
    let [high, low] = interval.get().to_be_bytes();
    message
        .get_mut(..6)
        .ok_or(VrrpProbeError::Encode)?
        .copy_from_slice(&[
            0x31,
            vrid.get(),
            priority,
            u8::try_from(count).map_err(|_| VrrpProbeError::Encode)?,
            high & 0x0f,
            low,
        ]);
    match family {
        Family::Ipv4 { source, addresses } => {
            let body = message
                .get_mut(VRRP_HEADER_LEN..)
                .ok_or(VrrpProbeError::Encode)?;
            for (slot, address) in body.as_chunks_mut::<4>().0.iter_mut().zip(addresses) {
                *slot = address.octets();
            }
            let checksum = ones_complement_checksum(&message);
            message
                .get_mut(6..8)
                .ok_or(VrrpProbeError::Encode)?
                .copy_from_slice(&checksum.to_be_bytes());
            encode_ipv4_frame(
                IPV4_DESTINATION_MAC,
                source_mac.bytes(),
                *source,
                IPV4_DESTINATION,
                255,
                IpProtocol::Unknown(VRRP_PROTOCOL),
                &message,
            )
            .ok_or(VrrpProbeError::Encode)
        }
        Family::Ipv6 { source, addresses } => {
            let body = message
                .get_mut(VRRP_HEADER_LEN..)
                .ok_or(VrrpProbeError::Encode)?;
            for (slot, address) in body.as_chunks_mut::<16>().0.iter_mut().zip(addresses) {
                *slot = address.octets();
            }
            let checksum = ipv6_pseudo_checksum(*source, IPV6_DESTINATION, VRRP_PROTOCOL, &message)
                .ok_or(VrrpProbeError::Encode)?;
            message
                .get_mut(6..8)
                .ok_or(VrrpProbeError::Encode)?
                .copy_from_slice(&checksum.to_be_bytes());
            encode_ipv6_frame(
                IPV6_DESTINATION_MAC,
                source_mac.bytes(),
                *source,
                IPV6_DESTINATION,
                255,
                IpProtocol::Unknown(VRRP_PROTOCOL),
                &message,
            )
            .ok_or(VrrpProbeError::Encode)
        }
    }
}

fn peer_v4(frame: &EthernetFrame<'_>, vrid: NonZeroU8, local: Ipv4Addr) -> bool {
    if frame.field != FrameField::EtherType(0x0800)
        || frame.destination != IPV4_DESTINATION_MAC
        || !frame.vlan_tags.is_empty()
        || MacAddress::new(frame.source).is_err()
    {
        return false;
    }
    let Ok(ip) = Ipv4Packet::new_checked(frame.payload) else {
        return false;
    };
    let reserved_flag = frame.payload.get(6).is_none_or(|byte| byte & 0x80 != 0);
    ip.version() == 4
        && !reserved_flag
        && !ip.more_frags()
        && ip.frag_offset() == 0
        && ip.hop_limit() == 255
        && ip.next_header() == IpProtocol::Unknown(VRRP_PROTOCOL)
        && ip.dst_addr() == IPV4_DESTINATION
        && ip.src_addr() != local
        && crate::validate_ipv4_target(ip.src_addr()).is_ok()
        && ip.verify_checksum()
        // Pre-filter VRID and decode header without allocating the address list
        && ip.payload().get(1) == Some(&vrid.get())
        && l2_codecs::decode_vrrp(ip.payload(), IpFamily::V4).is_ok_and(|claim| {
            let message_len = VRRP_HEADER_LEN + usize::from(claim.address_count) * 4;
            claim.virtual_router_id == vrid.get()
                && ip.payload().get(..message_len).is_some_and(|message| {
                    verify_vrrp_v3_checksum(message, VrrpChecksumScope::Ipv4)
                })
        })
}

fn peer_v6(frame: &EthernetFrame<'_>, vrid: NonZeroU8, local: Ipv6Addr) -> bool {
    if frame.field != FrameField::EtherType(0x86dd)
        || frame.destination != IPV6_DESTINATION_MAC
        || !frame.vlan_tags.is_empty()
        || MacAddress::new(frame.source).is_err()
    {
        return false;
    }
    let Ok(ip) = Ipv6Packet::new_checked(frame.payload) else {
        return false;
    };
    ip.version() == 6
        && ip.hop_limit() == 255
        && ip.next_header() == IpProtocol::Unknown(VRRP_PROTOCOL)
        && ip.dst_addr() == IPV6_DESTINATION
        && ip.src_addr() != local
        && ip.src_addr().is_unicast_link_local()
        && ip.payload().get(1) == Some(&vrid.get())
        && l2_codecs::decode_vrrp(ip.payload(), IpFamily::V6).is_ok_and(|claim| {
            let message_len = VRRP_HEADER_LEN + usize::from(claim.address_count) * 16;
            claim.virtual_router_id == vrid.get()
                && ip.payload().get(..message_len).is_some_and(|message| {
                    verify_vrrp_v3_checksum(
                        message,
                        VrrpChecksumScope::Ipv6 {
                            src: ip.src_addr(),
                            dst: ip.dst_addr(),
                        },
                    )
                })
        })
}

use crate::wire::unique;
