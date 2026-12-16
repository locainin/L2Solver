use std::{io, net::Ipv6Addr};

use l2_active::{Limits, NdpPlanError, NdpProbe, dhcpv6::Dhcpv6Probe, router::RouterProbe};
use l2_onpath::MacAddress;

use super::{Ipv6Assignment, NdpInterfaceInfo};

/// Select one unambiguous link-local IPv6 source on an eligible Ethernet interface
///
/// # Errors
/// Returns `Unsupported` for an unsuitable link or `InvalidInput` if no usable
/// unambiguous link-local IPv6 assignment matches
pub fn select_link_local(
    info: &NdpInterfaceInfo,
    requested: Option<Ipv6Addr>,
) -> io::Result<(MacAddress, Ipv6Addr)> {
    let interface = info.interface();
    if !interface.is_ethernet()
        || !interface.is_up()
        || interface.flags() & 0x1000 == 0
        || interface.mtu() < 1280
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IPv6 link-local probe requires an up multicast-capable Ethernet link with an IPv6-sized MTU",
        ));
    }
    let mac = MacAddress::new(interface.mac())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let mut selected = None;
    for assignment in info.assignments().iter().copied() {
        let address = assignment.address();
        if !address.is_unicast_link_local()
            || requested.is_some_and(|wanted| wanted != address)
            || !eligible(assignment)
        {
            continue;
        }
        if selected.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "multiple link-local IPv6 assignments match; select one unambiguous source",
            ));
        }
        selected = Some(address);
    }
    let source_ip = selected.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "no usable link-local IPv6 assignment is configured on the interface",
        )
    })?;
    Ok((mac, source_ip))
}

/// Prepare one IPv6 Router Solicitation from a verified link-local assignment
///
/// # Errors
/// Returns link eligibility, source-selection, or probe-planning errors
pub fn prepare_router(
    info: &NdpInterfaceInfo,
    requested: Option<Ipv6Addr>,
    expected: Option<Vec<MacAddress>>,
    limits: Limits,
) -> io::Result<RouterProbe> {
    let (mac, source_ip) = select_link_local(info, requested)?;
    RouterProbe::new(mac, source_ip, expected, limits)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// Prepare one `DHCPv6` Solicit from a verified link-local assignment
///
/// # Errors
/// Returns link eligibility, source-selection, or probe-planning errors
pub fn prepare_dhcpv6(
    info: &NdpInterfaceInfo,
    requested: Option<Ipv6Addr>,
    transaction: [u8; 3],
    expected: Option<Vec<MacAddress>>,
    limits: Limits,
) -> io::Result<Dhcpv6Probe> {
    let (mac, source_ip) = select_link_local(info, requested)?;
    Dhcpv6Probe::new(mac, source_ip, transaction, expected, limits)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// Select a kernel-assigned IPv6 source and prepare a solicitation candidate
///
/// Only an up, multicast-capable Ethernet interface with an IPv6-sized MTU is
/// eligible. Tentative, optimistic, DAD-failed and deprecated sources are
/// excluded, and multiple compatible assignments require an explicit source
/// A matching global prefix does not prove an on-link route. The privileged
/// sender must repeat discovery and verify the route before any global send
///
/// # Errors
/// Returns `Unsupported` for an unsuitable link or `InvalidInput` if the
/// source is absent, ambiguous, unusable or does not cover the target
pub fn prepare(
    info: &NdpInterfaceInfo,
    requested: Option<Ipv6Addr>,
    target: Ipv6Addr,
    expected: Option<MacAddress>,
    limits: Limits,
) -> io::Result<NdpProbe> {
    let interface = info.interface();
    if !interface.is_ethernet()
        || !interface.is_up()
        || interface.flags() & 0x1000 == 0
        || interface.mtu() < 1280
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NDP requires an up multicast-capable Ethernet link with an IPv6-sized MTU",
        ));
    }
    let mac = MacAddress::new(interface.mac())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let mut selected = None;
    for assignment in info.assignments().iter().copied() {
        if requested.is_some_and(|address| address != assignment.address()) || !eligible(assignment)
        {
            continue;
        }
        // The protocol planner owns unicast, prefix and target validation
        let probe = match NdpProbe::new(
            mac,
            assignment.address(),
            assignment.prefix_len(),
            target,
            expected,
            limits,
        ) {
            Ok(probe) => probe,
            Err(
                NdpPlanError::InvalidAddress
                | NdpPlanError::SameAddress
                | NdpPlanError::InvalidPrefix
                | NdpPlanError::TargetOffLink,
            ) => continue,
            Err(error) => return Err(io::Error::other(error)),
        };
        // A caller must choose when more than one assignment can reach the target
        if selected.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "multiple IPv6 assignments match; select one unambiguous source",
            ));
        }
        selected = Some(probe);
    }
    selected.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "no usable assigned IPv6 source covers the target",
        )
    })
}

pub const fn is_eligible(assignment: Ipv6Assignment) -> bool {
    // Exclude optimistic, DAD-failed, deprecated and tentative addresses
    const UNUSABLE_FLAGS: u8 = 0x04 | 0x08 | 0x20 | 0x40;
    let scope = if assignment.address().is_unicast_link_local() {
        0x20
    } else {
        0
    };
    assignment.flags() & UNUSABLE_FLAGS == 0 && assignment.scope() == scope
}

pub const fn prefix_contains(network: Ipv6Addr, prefix_len: u8, candidate: Ipv6Addr) -> bool {
    if prefix_len == 0 || prefix_len > 128 {
        return false;
    }
    let shift = 128 - prefix_len as u32;
    u128::from_be_bytes(network.octets()) >> shift
        == u128::from_be_bytes(candidate.octets()) >> shift
}

const fn eligible(assignment: Ipv6Assignment) -> bool {
    is_eligible(assignment)
}
