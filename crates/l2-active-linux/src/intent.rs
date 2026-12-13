#[cfg(test)]
#[path = "../tests/intent/dhcp.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/intent/ndp.rs"]
mod ndp_tests;

#[cfg(test)]
#[path = "../tests/intent/dot1x.rs"]
mod dot1x_tests;

use crate::{InterfaceInfo, select_arp_source};
use l2_active::{
    ArpProbe, Limits, NdpProbe, canary::CanaryTx, dhcp::DhcpProbe, dhcpv6::Dhcpv6Probe,
    dot1x::Dot1xProbe, router::RouterProbe,
};
use l2_onpath::MacAddress;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU32},
};

/// The fixed groups admitted for each receive-only operation
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenKind {
    Discovery,
    Stp,
    Vrrp { vrid: Option<NonZeroU8> },
    Hsrp { group: Option<u8> },
    Dtp,
    Vtp,
    Mpls,
    Isl,
    Canary,
}

/// Only these typed operations can be reconstructed by the worker
#[derive(Debug)]
pub enum IntentKind {
    Arp {
        source: Ipv4Addr,
        target: Ipv4Addr,
    },
    Dhcp {
        transaction: NonZeroU32,
    },
    Ndp {
        source: Ipv6Addr,
        prefix_len: u8,
        target: Ipv6Addr,
    },
    Listen(ListenKind),
    Dot1x,
    RouterSolicit {
        source: Ipv6Addr,
    },
    Dhcpv6 {
        source: Ipv6Addr,
        transaction: [u8; 3],
    },
    CanaryTx {
        destination: [u8; 6],
        payload: [u8; l2_canary::WIRE_LEN],
    },
}

/// One typed operation and the exact bytes admitted for its single send
#[derive(Debug)]
pub struct Intent {
    kind: IntentKind,
    source_mac: MacAddress,
    limits: Limits,
    frame: Vec<u8>,
}

impl Intent {
    pub fn arp(probe: &ArpProbe) -> io::Result<Self> {
        Ok(Self {
            kind: IntentKind::Arp {
                source: probe.source_ip(),
                target: probe.target(),
            },
            source_mac: probe.source_mac(),
            limits: probe.limits(),
            frame: crate::buffer::copy(probe.frame())?,
        })
    }

    pub fn dhcp(probe: &DhcpProbe) -> io::Result<Self> {
        // The allowlist is a reporting choice and does not alter transmitted bytes
        Ok(Self {
            kind: IntentKind::Dhcp {
                transaction: probe.transaction(),
            },
            source_mac: probe.source_mac(),
            limits: probe.limits(),
            frame: crate::buffer::copy(probe.frame())?,
        })
    }

    pub fn ndp(probe: &NdpProbe) -> io::Result<Self> {
        Ok(Self {
            kind: IntentKind::Ndp {
                source: probe.source_ip(),
                prefix_len: probe.prefix_len(),
                target: probe.target(),
            },
            source_mac: probe.source_mac(),
            limits: probe.limits(),
            frame: crate::buffer::copy(probe.frame())?,
        })
    }

    pub fn dot1x(probe: &Dot1xProbe) -> io::Result<Self> {
        Ok(Self {
            kind: IntentKind::Dot1x,
            source_mac: probe.source_mac(),
            limits: probe.limits(),
            frame: crate::buffer::copy(probe.frame())?,
        })
    }

    pub fn router_solicit(probe: &RouterProbe) -> io::Result<Self> {
        Ok(Self {
            kind: IntentKind::RouterSolicit {
                source: probe.source_ip(),
            },
            source_mac: probe.source_mac(),
            limits: probe.limits(),
            frame: crate::buffer::copy(probe.frame())?,
        })
    }

    pub fn dhcpv6(probe: &Dhcpv6Probe) -> io::Result<Self> {
        Ok(Self {
            kind: IntentKind::Dhcpv6 {
                source: probe.source_ip(),
                transaction: probe.transaction(),
            },
            source_mac: probe.source_mac(),
            limits: probe.limits(),
            frame: crate::buffer::copy(probe.frame())?,
        })
    }

    pub fn canary_tx(tx: &CanaryTx) -> io::Result<Self> {
        Ok(Self {
            kind: IntentKind::CanaryTx {
                destination: tx.destination(),
                payload: *tx.payload(),
            },
            source_mac: tx.source_mac(),
            limits: tx.limits(),
            frame: crate::buffer::copy(tx.frame())?,
        })
    }

    pub const fn listen(source_mac: MacAddress, limits: Limits, kind: ListenKind) -> Self {
        Self {
            kind: IntentKind::Listen(kind),
            source_mac,
            limits,
            frame: Vec::new(),
        }
    }

    pub const fn listen_kind(&self) -> Option<ListenKind> {
        match self.kind {
            IntentKind::Listen(kind) => Some(kind),
            _ => None,
        }
    }

    pub fn frame(&self) -> &[u8] {
        &self.frame
    }
    pub const fn kind(&self) -> &IntentKind {
        &self.kind
    }
    pub const fn tag(&self) -> u8 {
        match self.kind {
            IntentKind::Arp { .. } => 1,
            IntentKind::Dhcp { .. } => 2,
            IntentKind::Ndp { .. } => 3,
            IntentKind::Listen(ListenKind::Discovery) => 4,
            IntentKind::Listen(ListenKind::Stp) => 5,
            IntentKind::Dot1x => 6,
            IntentKind::Listen(ListenKind::Vrrp { .. }) => 7,
            IntentKind::Listen(ListenKind::Hsrp { .. }) => 8,
            IntentKind::Listen(ListenKind::Dtp) => 9,
            IntentKind::Listen(ListenKind::Vtp) => 10,
            IntentKind::Listen(ListenKind::Mpls) => 11,
            IntentKind::Listen(ListenKind::Isl) => 12,
            IntentKind::RouterSolicit { .. } => 13,
            IntentKind::Dhcpv6 { .. } => 14,
            IntentKind::Listen(ListenKind::Canary) => 15,
            IntentKind::CanaryTx { .. } => 16,
        }
    }

    pub fn profile(&self) -> u16 {
        match self.kind {
            IntentKind::Listen(ListenKind::Vrrp { vrid }) => {
                vrid.map_or(0, |value| u16::from(value.get()))
            }
            IntentKind::Listen(ListenKind::Hsrp { group }) => {
                group.map_or(0, |value| u16::from(value) + 1)
            }
            _ => 0,
        }
    }
    pub const fn limits(&self) -> Limits {
        self.limits
    }
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    pub fn validate(&self, info: &InterfaceInfo) -> io::Result<()> {
        if self.listen_kind().is_some() {
            validate_interface(info, self.source_mac)?;
        } else {
            validate_ethernet(info, self.source_mac, &self.frame)?;
        }
        // Listening and IPv6/EAPOL group replies require multicast reception
        let needs_multicast = self
            .listen_kind()
            .is_some_and(|kind| !matches!(kind, ListenKind::Mpls | ListenKind::Canary))
            || matches!(
                self.kind,
                IntentKind::Dot1x | IntentKind::RouterSolicit { .. } | IntentKind::Dhcpv6 { .. }
            );
        if needs_multicast && info.flags() & 0x1000 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "operation requires a multicast-capable interface",
            ));
        }
        if let IntentKind::Arp { source, target } = self.kind {
            select_arp_source(info, Some(source), target)?;
        }
        Ok(())
    }
}

pub fn validate_ethernet(
    info: &InterfaceInfo,
    source_mac: MacAddress,
    frame: &[u8],
) -> io::Result<()> {
    validate_interface(info, source_mac)?;
    let payload = frame
        .len()
        .checked_sub(14)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "short Ethernet frame"))?;
    if u64::try_from(payload).map_err(io::Error::other)? > u64::from(info.mtu()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "selected interface MTU is too small for the request",
        ));
    }
    Ok(())
}

fn validate_interface(info: &InterfaceInfo, source_mac: MacAddress) -> io::Result<()> {
    if info.vlan().is_some_and(|vlan| !vlan.reorders_headers()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "VLAN interfaces require header reordering",
        ));
    }
    if !info.is_ethernet() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "probe requires an Ethernet interface",
        ));
    }
    if !info.is_up() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "selected interface is down",
        ));
    }
    if info.mac() != source_mac.bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source MAC does not match the selected interface",
        ));
    }
    Ok(())
}
