//! IPv6 and extended-operation admission verification against pinned interface state

use std::{io, sync::atomic::AtomicBool, time::Instant};

use crate::{
    InterfaceInfo, InterfaceSelector,
    intent::{Intent, IntentKind},
};

fn discover_verified_ipv6(
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<crate::ndp::NdpInterfaceInfo> {
    let current = crate::ndp::discover_until(selector, deadline, cancelled)?;
    if current.interface().identity() != info.identity() {
        return Err(io::Error::other("interface changed during IPv6 admission"));
    }
    if current.interface().vlan() != info.vlan() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            crate::VlanScopeChanged,
        ));
    }
    Ok(current)
}

pub(super) fn verify_admission(
    intent: &Intent,
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    intent.validate(info)?;
    if let IntentKind::Ndp {
        source,
        target,
        prefix_len,
    } = intent.kind()
    {
        let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
        let prepared =
            crate::ndp::prepare(&current, Some(*source), *target, None, intent.limits())?;
        if prepared.source_mac() != intent.source_mac()
            || prepared.prefix_len() != *prefix_len
            || prepared.frame() != intent.frame()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NDP request does not match the selected IPv6 assignment",
            ));
        }
        if !source.is_unicast_link_local() {
            // A configured prefix alone cannot establish a global on-link target
            crate::route::verify_on_link(
                selector,
                info.identity(),
                *source,
                *target,
                deadline,
                cancelled,
            )?;
        }
    } else if let IntentKind::RouterSolicit { source } | IntentKind::Dhcpv6 { source, .. } =
        intent.kind()
    {
        verify_link_local_admission(intent, *source, info, selector, deadline, cancelled)?;
    } else if let IntentKind::Extended(extended) = intent.kind() {
        verify_extended_ipv6_admission(intent, extended, info, selector, deadline, cancelled)?;
    }
    Ok(())
}

fn verify_link_local_admission(
    intent: &Intent,
    source: std::net::Ipv6Addr,
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
    let (mac, verified_source) = crate::ndp::select_link_local(&current, Some(source))?;
    if mac != intent.source_mac() || verified_source != source {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv6 link-local request does not match the selected interface assignment",
        ));
    }
    Ok(())
}

fn verify_extended_ipv6_admission(
    intent: &Intent,
    extended: &crate::intent::ExtendedIntentKind,
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    match extended {
        crate::intent::ExtendedIntentKind::RaGuard { source_ip, .. }
        | crate::intent::ExtendedIntentKind::VrrpV3 {
            family:
                crate::intent::VrrpFamily::Ipv6 {
                    source: source_ip, ..
                },
            ..
        } => verify_link_local_admission(intent, *source_ip, info, selector, deadline, cancelled)?,
        crate::intent::ExtendedIntentKind::Dhcpv6Shield {
            server_ip,
            client_ip,
            ..
        } => {
            verify_extended_dhcpv6_shield(
                info, selector, *server_ip, *client_ip, deadline, cancelled,
            )?;
        }
        crate::intent::ExtendedIntentKind::NeighborOverride {
            observer_ip,
            target_ip,
            prefix_len,
            ..
        } => {
            verify_extended_neighbor_override(
                info,
                selector,
                *observer_ip,
                *target_ip,
                *prefix_len,
                deadline,
                cancelled,
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn verify_extended_dhcpv6_shield(
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    server_ip: std::net::Ipv6Addr,
    client_ip: std::net::Ipv6Addr,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
    if current.interface().mtu() < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DHCPv6 Shield requires an IPv6-sized MTU",
        ));
    }
    let eligible_source = current.assignments().iter().copied().any(|assignment| {
        crate::ndp::is_eligible(assignment)
            && assignment.address() == server_ip
            && server_ip.is_unicast_link_local() == client_ip.is_unicast_link_local()
            && crate::ndp::prefix_contains(assignment.address(), assignment.prefix_len(), client_ip)
    });
    if !eligible_source {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DHCPv6 Shield requires an eligible on-link IPv6 server assignment",
        ));
    }
    if !server_ip.is_unicast_link_local() {
        crate::route::verify_on_link(
            selector,
            info.identity(),
            server_ip,
            client_ip,
            deadline,
            cancelled,
        )?;
    }
    Ok(())
}

fn verify_extended_neighbor_override(
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    observer_ip: std::net::Ipv6Addr,
    target_ip: std::net::Ipv6Addr,
    prefix_len: u8,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
    if current.interface().mtu() < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "neighbor override requires an IPv6-sized MTU",
        ));
    }
    let matched = current.assignments().iter().copied().find(|assignment| {
        crate::ndp::is_eligible(*assignment)
            && assignment.prefix_len() == prefix_len
            && assignment.address().is_unicast_link_local() == observer_ip.is_unicast_link_local()
            && crate::ndp::prefix_contains(assignment.address(), prefix_len, observer_ip)
            && crate::ndp::prefix_contains(assignment.address(), prefix_len, target_ip)
    });
    let Some(assignment) = matched else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "neighbor override requires an eligible matching IPv6 prefix assignment",
        ));
    };
    if !observer_ip.is_unicast_link_local() {
        crate::route::verify_on_link(
            selector,
            info.identity(),
            assignment.address(),
            observer_ip,
            deadline,
            cancelled,
        )?;
        crate::route::verify_on_link(
            selector,
            info.identity(),
            assignment.address(),
            target_ip,
            deadline,
            cancelled,
        )?;
    }
    Ok(())
}
