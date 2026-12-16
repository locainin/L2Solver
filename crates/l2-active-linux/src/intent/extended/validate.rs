use std::io;

use l2_onpath::MacAddress;

use crate::InterfaceInfo;

use super::{
    ExtendedIntentKind, VrrpFamily,
    wire_helpers::{validate_ipv6_on_link, validate_ipv6_pair_on_link},
};

impl ExtendedIntentKind {
    pub(crate) fn validate(&self, info: &InterfaceInfo) -> io::Result<()> {
        self.validate_non_vlan(info)?;
        self.validate_scope(info)
    }

    fn validate_non_vlan(&self, info: &InterfaceInfo) -> io::Result<()> {
        if info.vlan().is_none() {
            return Ok(());
        }
        let reason = match self {
            Self::TaggedArp { .. } => {
                Some("explicit tagged ARP transmission requires a non-VLAN interface")
            }
            Self::ProviderQinQProbe { .. } | Self::ProviderQinQMonitor { .. } => {
                Some("provider-QinQ assessment requires a non-VLAN interface")
            }
            Self::Vxlan { .. } => Some("VXLAN assessment requires a non-VLAN interface"),
            Self::IslCanary { .. } => Some("Cisco ISL assessment requires a non-VLAN interface"),
            Self::StpLoad { .. }
            | Self::StpAlternate { .. }
            | Self::Mstp { .. }
            | Self::Pvst { .. } => Some("spanning-tree assessment requires a non-VLAN interface"),
            Self::CdpRefresh { .. } | Self::LldpMed { .. } | Self::Dcbx { .. } => {
                Some("link discovery assessment requires a non-VLAN interface")
            }
            Self::HsrpAdvertisement { .. } => {
                Some("HSRP advertisement assessment requires a non-VLAN interface")
            }
            Self::Lacp { .. } | Self::Pagp { .. } | Self::Udld { .. } => {
                Some("link-control assessment requires a non-VLAN interface")
            }
            Self::MkaPosture { .. } => {
                Some("MKA posture assessment requires a physical non-VLAN interface")
            }
            Self::EapolKeyMonitor { .. } | Self::EapolKeyRelay { .. } => {
                Some("EAPOL-Key assessment requires a physical non-VLAN interface")
            }
            Self::VtpDatabaseRequest { .. } => {
                Some("VTP database acquisition requires a physical non-VLAN interface")
            }
            Self::RaGuard { .. }
            | Self::Dhcpv6Shield { .. }
            | Self::NeighborOverride { .. }
            | Self::VrrpV3 { .. }
            | Self::GlbpMonitor { .. }
            | Self::GlbpProbe { .. }
            | Self::PppoeDiscovery { .. } => None,
        };
        if let Some(message) = reason {
            return Err(io::Error::new(io::ErrorKind::Unsupported, message));
        }
        Ok(())
    }

    fn validate_scope(&self, info: &InterfaceInfo) -> io::Result<()> {
        match self {
            Self::RaGuard { source_ip, .. } if !info.has_ipv6_address(*source_ip) => {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "RA Guard source is not assigned to the selected interface",
                ))
            }
            Self::Dhcpv6Shield {
                server_ip,
                client_ip,
                ..
            } => validate_ipv6_on_link(info, *server_ip, *client_ip, "DHCPv6 Shield"),
            Self::NeighborOverride {
                observer_ip,
                target_ip,
                ..
            } => validate_ipv6_pair_on_link(info, *observer_ip, *target_ip, "neighbor override"),
            Self::TaggedArp {
                claimed_ip,
                target_ip,
                ..
            } => {
                crate::select_arp_source(info, None, *claimed_ip)?;
                crate::select_arp_source(info, None, *target_ip).map(|_| ())
            }
            Self::Vxlan {
                destination, steps, ..
            } => {
                for step in steps {
                    crate::select_arp_source(info, Some(step.source().ip()), destination.ip())?;
                }
                Ok(())
            }
            Self::EapolKeyMonitor {
                authenticator,
                supplicant,
                ..
            }
            | Self::EapolKeyRelay {
                authenticator,
                supplicant,
                ..
            } if *authenticator == MacAddress::new(info.mac()).map_err(io::Error::other)?
                || *supplicant == MacAddress::new(info.mac()).map_err(io::Error::other)? =>
            {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "EAPOL-Key peers must differ from the selected interface identity",
                ))
            }
            Self::HsrpAdvertisement {
                source_ip,
                virtual_ip,
                ..
            }
            | Self::GlbpProbe {
                source_ip,
                virtual_ip,
                ..
            } => crate::select_arp_source(info, Some(*source_ip), *virtual_ip).map(|_| ()),
            Self::VrrpV3 {
                family: VrrpFamily::Ipv4 { source, addresses },
                ..
            } => validate_vrrp_ipv4(info, *source, addresses),
            Self::VrrpV3 {
                family: VrrpFamily::Ipv6 { source, .. },
                ..
            } if !info.has_ipv6_address(*source) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VRRPv3 IPv6 source is not assigned to the selected interface",
            )),
            Self::PppoeDiscovery { .. } if info.flags() & 0x0002 == 0 => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "PPPoE discovery requires a broadcast-capable interface",
            )),
            _ => Ok(()),
        }
    }
}

fn validate_vrrp_ipv4(
    info: &InterfaceInfo,
    source: std::net::Ipv4Addr,
    addresses: &[std::net::Ipv4Addr],
) -> io::Result<()> {
    if addresses.is_empty() {
        return Err(crate::wire::invalid_record());
    }
    for address in addresses {
        crate::select_arp_source(info, Some(source), *address)?;
    }
    Ok(())
}
