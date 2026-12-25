//! Interface, MTU, multicast, and protocol-scope validation for core intents

use std::{io, net::Ipv4Addr};

use l2_active::{canary::CanaryEncapsulation, dot1x::RelayDestination};
use l2_core::MacAddress;

use crate::{InterfaceInfo, select_arp_source, select_ipv4_source};

use super::types::{Intent, IntentKind, ListenKind, MembershipPlan, MplsScope};

impl Intent {
    pub fn validate(&self, info: &InterfaceInfo) -> io::Result<()> {
        validate_interface(info, self.source_mac)?;
        for attempt in 0..self.max_sends() {
            let frame = self.expected_frame(attempt).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "active intent has an incomplete frame sequence",
                )
            })?;
            validate_frame_mtu(info, frame)?;
        }
        // Listening and IPv6/EAPOL group replies require multicast reception
        let needs_multicast = !matches!(
            self.membership(),
            MembershipPlan::None
                | MembershipPlan::Unicast
                | MembershipPlan::Listen(
                    ListenKind::Mpls
                        | ListenKind::Canary
                        | ListenKind::CanarySingleTagged { .. }
                        | ListenKind::CanaryDoubleTagged { .. }
                )
        ) || matches!(self.kind, IntentKind::Dhcpv6 { .. });
        if needs_multicast && info.flags() & 0x1000 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "operation requires a multicast-capable interface",
            ));
        }
        // DHCP load and server transactions use the all-ones Ethernet and IPv4
        // broadcast destinations. Multicast support is unrelated to that path.
        if matches!(
            &self.kind,
            IntentKind::DhcpDiscoverLoad { .. } | IntentKind::DhcpRogueServer { .. }
        ) && info.flags() & 0x0002 == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "operation requires a broadcast-capable interface",
            ));
        }
        self.validate_protocol_scope(info)
    }

    fn validate_protocol_scope(&self, info: &InterfaceInfo) -> io::Result<()> {
        match &self.kind {
            IntentKind::Listen(ListenKind::CanaryDoubleTagged {
                outer_vlan,
                inner_vlan,
            }) if !(1..=4094).contains(outer_vlan)
                || !(1..=4094).contains(inner_vlan)
                || outer_vlan == inner_vlan =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "double-tag canary listener requires distinct VLAN IDs from 1 through 4094",
                ));
            }
            IntentKind::Listen(ListenKind::CanarySingleTagged { vlan })
                if !(1..=4094).contains(vlan) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "single-tag canary listener requires a VLAN ID from 1 through 4094",
                ));
            }
            _ => {}
        }
        if let Some((source, target)) = self.ipv4_arp_scope() {
            select_arp_source(info, Some(source), target)?;
        }
        if let Some(scope) = self.mpls_scope() {
            // Encapsulated MPLS destinations may sit behind an LSR in a remote prefix
            select_ipv4_source(info, Some(scope.source_ip), scope.destination_ip)?;
            if scope.destination_mac == self.source_mac {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MPLS destination MAC must differ from the selected interface",
                ));
            }
        }
        if let IntentKind::Extended(kind) = &self.kind {
            kind.validate(info)?;
        }
        if let IntentKind::Dot1xRelay {
            ingress_source,
            destination,
            transparent,
            ..
        } = &self.kind
        {
            self.validate_dot1x_relay(*ingress_source, *destination, *transparent)?;
        }
        if info.vlan().is_some() {
            self.validate_non_vlan_only()?;
        }
        Ok(())
    }

    fn validate_non_vlan_only(&self) -> io::Result<()> {
        if matches!(
            &self.kind,
            IntentKind::CanaryTx {
                encapsulation: CanaryEncapsulation::SingleTagged { .. }
                    | CanaryEncapsulation::DoubleTagged { .. },
                ..
            }
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "explicit tagged transmission requires a non-VLAN interface to avoid implicit tagging",
            ));
        }
        if matches!(
            &self.kind,
            IntentKind::Listen(
                ListenKind::CanarySingleTagged { .. } | ListenKind::CanaryDoubleTagged { .. }
            )
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "explicit tagged canary monitoring requires a non-VLAN interface",
            ));
        }
        if matches!(
            &self.kind,
            IntentKind::DtpProbe { .. }
                | IntentKind::StpGuardProbe
                | IntentKind::CdpAdvertiseProbe { .. }
                | IntentKind::CdpLoadProbe { .. }
                | IntentKind::Listen(ListenKind::Dot1xRelay)
                | IntentKind::Dot1xRelay { .. }
                | IntentKind::HsrpActiveProbe { .. }
                | IntentKind::StpTcnProbe
                | IntentKind::VtpAddVlanProbe { .. }
                | IntentKind::VtpAddVlanTransaction { .. }
                | IntentKind::VtpDeleteVlanTransaction { .. }
                | IntentKind::DhcpDiscoverLoad { .. }
                | IntentKind::DhcpRogueServer { .. }
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "active control-protocol assessment requires a non-VLAN interface",
            ));
        }
        Ok(())
    }

    fn validate_dot1x_relay(
        &self,
        ingress_source: MacAddress,
        destination: RelayDestination,
        transparent: bool,
    ) -> io::Result<()> {
        let frame_source = self
            .frame()
            .get(6..12)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "short relay frame"))?;
        let expected_source = if transparent {
            ingress_source.bytes()
        } else {
            self.source_mac.bytes()
        };
        if frame_source != expected_source {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay frame source does not match its typed identity mode",
            ));
        }
        if transparent && ingress_source == self.source_mac {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transparent relay peer must differ from the selected interface",
            ));
        }
        if matches!(destination, RelayDestination::Unicast(mac) if mac == self.source_mac) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay destination must differ from the selected interface",
            ));
        }
        Ok(())
    }

    const fn ipv4_arp_scope(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        match &self.kind {
            IntentKind::Arp { source, target } => Some((*source, *target)),
            IntentKind::HsrpActiveProbe {
                source, virtual_ip, ..
            } => Some((*source, *virtual_ip)),
            IntentKind::DhcpRelease {
                client_ip,
                server_ip,
                ..
            } => Some((*client_ip, *server_ip)),
            IntentKind::DhcpRogueServer { scope, lease, .. } => {
                Some((scope.server_ip(), lease.address()))
            }
            _ => None,
        }
    }

    const fn mpls_scope(&self) -> Option<MplsScope> {
        match &self.kind {
            IntentKind::MplsUdpProbe { scope, .. }
            | IntentKind::MplsTcpSynProbe { scope, .. }
            | IntentKind::MplsIcmpEchoProbe { scope, .. } => Some(*scope),
            _ => None,
        }
    }
}

fn validate_frame_mtu(info: &InterfaceInfo, frame: &[u8]) -> io::Result<()> {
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
