//! Typed `HelperLink::open_*` constructors for each admitted operation

use std::{io, path::Path, sync::atomic::AtomicBool, time::Instant};

use l2_active::{
    ArpProbe, Limits, NdpProbe,
    canary::{CanaryMonitor, CanaryTx},
    dhcp::{DhcpDiscoverLoadProbe, DhcpProbe, DhcpReleaseProbe, DhcpRogueServerProbe},
    dhcpv6::Dhcpv6Probe,
    discovery::{CdpAdvertiseProbe, CdpLoadProbe},
    dot1x::{Dot1xProbe, Dot1xRelayProbe},
    first_hop::{
        hsrp::{HsrpActiveProbe, HsrpMonitor},
        vrrp::VrrpMonitor,
    },
    isl::IslMonitor,
    mpls::{MplsIcmpEchoProbe, MplsMonitor, MplsTcpSynProbe, MplsUdpProbe},
    router::RouterProbe,
    stp::{StpGuardProbe, StpTcnProbe},
    switching::{
        dtp::{DtpMonitor, DtpProbe},
        vtp::{
            VtpAddVlanProbe, VtpAddVlanTransactionProbe, VtpDatabaseSnapshot, VtpDeleteVlanProbe,
            VtpMonitor,
        },
    },
};
use l2_core::MacAddress;

use crate::{
    InterfaceInfo, InterfaceSelector,
    intent::{ActiveAssessmentAcknowledgement, Intent, ListenKind},
};

use super::{extended_plan::ExtendedPlan, link::HelperLink};

macro_rules! define_open {
    (
        $(#[$meta:meta])*
        pub fn $name:ident(expected: &InterfaceInfo, $($arg:ident: $arg_ty:ty),+) => |$exp:ident| $intent:expr
    ) => {
        $(#[$meta])*
        pub fn $name(
            executable: &Path,
            selector: &InterfaceSelector,
            $exp: &InterfaceInfo,
            $($arg: $arg_ty),+,
            requested_deadline: Instant,
            cancelled: &AtomicBool,
        ) -> io::Result<Self> {
            Self::open_operation(
                executable,
                selector,
                $exp,
                $intent,
                requested_deadline,
                cancelled,
            )
        }
    };
    (
        $(#[$meta:meta])*
        pub fn $name:ident(expected: &crate::ndp::NdpInterfaceInfo, $($arg:ident: $arg_ty:ty),+) => $intent:expr
    ) => {
        $(#[$meta])*
        pub fn $name(
            executable: &Path,
            selector: &InterfaceSelector,
            expected: &crate::ndp::NdpInterfaceInfo,
            $($arg: $arg_ty),+,
            requested_deadline: Instant,
            cancelled: &AtomicBool,
        ) -> io::Result<Self> {
            Self::open_operation(
                executable,
                selector,
                expected.interface(),
                $intent,
                requested_deadline,
                cancelled,
            )
        }
    };
}

impl HelperLink {
    /// Launch one sealed extended plan through the typed helper boundary
    ///
    /// # Errors
    /// Returns scope, acknowledgement, reconstruction, helper-launch, or admission errors
    pub fn open_extended<P: ExtendedPlan>(
        executable: &Path,
        selector: &InterfaceSelector,
        expected: &InterfaceInfo,
        plan: &P,
        acknowledgement: Option<ActiveAssessmentAcknowledgement>,
        requested_deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<Self> {
        plan.open_helper(
            executable,
            selector,
            expected,
            acknowledgement,
            requested_deadline,
            cancelled,
        )
    }

    define_open!(
        /// Launch a helper for a fixed probe and the previously discovered interface
        ///
        /// The helper executable must be a trusted installation of the matching
        /// version; it needs Linux `CAP_NET_RAW` to open its own packet socket
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open(expected: &InterfaceInfo, probe: &ArpProbe) => |expected| Intent::arp(probe)
    );

    define_open!(
        /// Launch one helper for a fixed DHCP Discover on the selected interface
        ///
        /// The worker reconstructs the request from its own checked MAC and XID
        ///
        /// # Errors
        /// Returns launch, credential, admission, encoding, or capability errors
        pub fn open_dhcp(expected: &InterfaceInfo, probe: &DhcpProbe) => |expected| Intent::dhcp(probe)
    );

    define_open!(
        /// Launch one typed unicast `DHCPRELEASE` lease-control request
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open_dhcp_release(expected: &InterfaceInfo, probe: &DhcpReleaseProbe) => |expected| Intent::dhcp_release(probe)
    );

    define_open!(
        /// Launch one finite multi-identity DHCP Discover assessment
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open_dhcp_discover_load(
            expected: &InterfaceInfo,
            probe: &DhcpDiscoverLoadProbe,
            acknowledgement: ActiveAssessmentAcknowledgement
        ) => |expected| Intent::dhcp_discover_load(probe, acknowledgement)
    );

    define_open!(
        /// Launch one bounded, exactly correlated DHCP server exchange
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open_dhcp_rogue_server(
            expected: &InterfaceInfo,
            probe: &DhcpRogueServerProbe,
            acknowledgement: ActiveAssessmentAcknowledgement
        ) => |expected| Intent::dhcp_rogue_server(probe, acknowledgement)
    );

    define_open!(
        /// Launch one helper for a fixed NDP solicitation on the selected interface
        ///
        /// The worker rechecks the assigned IPv6 source and target scope before send
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open_ndp(expected: &crate::ndp::NdpInterfaceInfo, probe: &NdpProbe) => Intent::ndp(probe)
    );

    define_open!(
        /// Launch one fixed 802.1X Start on an explicitly dedicated interface
        ///
        /// The operator must acknowledge that the selected interface is dedicated;
        /// a Start can affect another supplicant using the same interface
        ///
        /// # Errors
        /// Returns `PermissionDenied` without acknowledgement, or launch,
        /// credential, admission, multicast membership, or capability errors
        pub fn open_dot1x(
            expected: &InterfaceInfo,
            probe: &Dot1xProbe,
            dedicated_interface_ack: bool
        ) => |expected| {
            if dedicated_interface_ack {
                Intent::dot1x(probe)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "802.1X requires explicit dedicated-interface acknowledgement",
                ))
            }
        }
    );

    define_open!(
        /// Launch a receive-only helper for bounded EAP relay traffic
        ///
        /// # Errors
        /// Returns launch, credential, admission, multicast membership, or capability errors
        pub fn open_dot1x_relay_listener(expected: &InterfaceInfo, limits: Limits) => |expected| {
            listen_intent(expected, limits, ListenKind::Dot1xRelay)
        }
    );

    define_open!(
        /// Launch one independently reconstructed, EAP-only relay transmission
        ///
        /// # Errors
        /// Returns launch, credential, admission, encoding, or capability errors
        pub fn open_dot1x_relay(
            expected: &InterfaceInfo,
            probe: &Dot1xRelayProbe,
            dedicated_interface_ack: bool
        ) => |expected| {
            if dedicated_interface_ack {
                Intent::dot1x_relay_on(
                    probe,
                    MacAddress::new(expected.mac()).map_err(io::Error::other)?,
                )
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "802.1X relay requires dedicated-interface acknowledgement",
                ))
            }
        }
    );

    define_open!(
        /// Launch a receive-only helper for fixed LLDP and CDP multicast scopes
        ///
        /// No promiscuous mode is requested, and no send is permitted
        ///
        /// # Errors
        /// Returns launch, credential, multicast membership, or capability errors
        pub fn open_discovery(expected: &InterfaceInfo, limits: Limits) => |expected| {
            listen_intent(expected, limits, ListenKind::Discovery)
        }
    );

    define_open!(
        /// Launch a receive-only helper for the fixed STP multicast destination
        ///
        /// No promiscuous mode is requested, and no send is permitted
        ///
        /// # Errors
        /// Returns launch, credential, multicast membership, or capability errors
        pub fn open_stp(expected: &InterfaceInfo, limits: Limits) => |expected| {
            listen_intent(expected, limits, ListenKind::Stp)
        }
    );

    define_open!(
        /// Launch a receive-only helper for IPv4 `VRRPv3` advertisements
        ///
        /// Use the same monitor selection when collecting through this link
        ///
        /// # Errors
        /// Returns launch, admission, multicast membership, or capability errors
        pub fn open_vrrp(expected: &InterfaceInfo, monitor: &VrrpMonitor) => |expected| {
            listen_intent(
                expected,
                monitor.limits(),
                ListenKind::Vrrp {
                    vrid: monitor.vrid(),
                },
            )
        }
    );

    define_open!(
        /// Launch a receive-only helper for IPv4 `HSRPv1` messages
        ///
        /// Use the same monitor selection when collecting through this link
        ///
        /// # Errors
        /// Returns launch, admission, multicast membership, or capability errors
        pub fn open_hsrp(expected: &InterfaceInfo, monitor: &HsrpMonitor) => |expected| {
            listen_intent(
                expected,
                monitor.limits(),
                ListenKind::Hsrp {
                    group: monitor.group(),
                },
            )
        }
    );

    define_open!(
        /// Launch the bounded `HSRPv1` maximum-priority Active-role assessment
        ///
        /// # Errors
        /// Returns launch, admission, multicast membership, or capability errors
        pub fn open_hsrp_active_probe(expected: &InterfaceInfo, probe: &HsrpActiveProbe) => |expected| {
            Intent::hsrp_active_probe(probe)
        }
    );

    define_open!(
        /// Launch a receive-only helper for the Cisco DTP multicast profile
        ///
        /// Use the same monitor for collection through this link
        ///
        /// # Errors
        /// Returns launch, admission, multicast membership, or capability errors
        pub fn open_dtp(expected: &InterfaceInfo, monitor: &DtpMonitor) => |expected| {
            listen_intent(expected, monitor.limits(), ListenKind::Dtp)
        }
    );

    define_open!(
        /// Launch a helper for the fixed three-frame DTP Dynamic Desirable assessment
        ///
        /// # Errors
        /// Returns launch, admission, multicast membership, or capability errors
        pub fn open_dtp_probe(expected: &InterfaceInfo, probe: &DtpProbe) => |expected| {
            Intent::dtp_probe(probe)
        }
    );

    define_open!(
        /// Open one fixed superior-BPDU guard assessment
        ///
        /// # Errors
        /// Returns an error if scope validation, helper startup, or typed admission fails
        pub fn open_stp_guard_probe(expected: &InterfaceInfo, probe: &StpGuardProbe) => |expected| {
            Intent::stp_guard_probe(probe)
        }
    );

    define_open!(
        /// Open one fixed spanning-tree Topology Change Notification assessment
        ///
        /// # Errors
        /// Returns an error if scope validation, helper startup, or typed admission fails
        pub fn open_stp_tcn_probe(expected: &InterfaceInfo, probe: &StpTcnProbe) => |expected| {
            Intent::stp_tcn_probe(probe)
        }
    );

    define_open!(
        /// Open one fixed VTP add-one-VLAN subset-advertisement assessment
        ///
        /// # Errors
        /// Returns an error if scope validation, helper startup, or typed admission fails
        pub fn open_vtp_add_vlan_probe(expected: &InterfaceInfo, probe: &VtpAddVlanProbe) => |expected| {
            Intent::vtp_add_vlan_probe(probe)
        }
    );

    define_open!(
        /// Open one digest-consistent VTP add transaction reconstructed by the helper
        ///
        /// # Errors
        /// Returns an error if scope validation, helper startup, or typed admission fails
        pub fn open_vtp_add_vlan_transaction(expected: &InterfaceInfo, probe: &VtpAddVlanTransactionProbe) => |expected| {
            Intent::vtp_add_vlan_transaction(probe)
        }
    );

    define_open!(
        /// Open one digest-consistent VTP delete transaction reconstructed by the helper
        ///
        /// # Errors
        /// Returns an error if scope validation, helper startup, or typed admission fails
        pub fn open_vtp_delete_vlan_transaction(
            expected: &InterfaceInfo,
            probe: &VtpDeleteVlanProbe,
            snapshot: &VtpDatabaseSnapshot
        ) => |expected| Intent::vtp_delete_vlan_transaction_from_snapshot(probe, snapshot)
    );

    define_open!(
        /// Open one fixed CDP virtual-device advertisement assessment
        ///
        /// # Errors
        /// Returns an error if scope validation, helper startup, or typed admission fails
        pub fn open_cdp_advertise_probe(expected: &InterfaceInfo, probe: &CdpAdvertiseProbe) => |expected| {
            Intent::cdp_advertise_probe(probe)
        }
    );

    define_open!(
        /// Open one bounded sequence of distinct CDP virtual-neighbor advertisements
        ///
        /// # Errors
        /// Returns an error if scope validation, helper startup, or typed admission fails
        pub fn open_cdp_load_probe(expected: &InterfaceInfo, probe: &CdpLoadProbe) => |expected| {
            Intent::cdp_load_probe(probe)
        }
    );

    define_open!(
        /// Launch a receive-only helper for the Cisco VTP multicast profile
        ///
        /// Use the same monitor for collection through this link
        ///
        /// # Errors
        /// Returns launch, admission, multicast membership, or capability errors
        pub fn open_vtp(expected: &InterfaceInfo, monitor: &VtpMonitor) => |expected| {
            listen_intent(expected, monitor.limits(), ListenKind::Vtp)
        }
    );

    define_open!(
        /// Launch a receive-only helper for MPLS frames addressed to the local MAC
        ///
        /// Use the same monitor selection when collecting through this link
        ///
        /// # Errors
        /// Returns an error for a nonlocal destination, or on launch or admission
        pub fn open_mpls(expected: &InterfaceInfo, monitor: &MplsMonitor) => |expected| {
            if monitor.destination().bytes() == expected.mac() {
                Ok(Intent::listen(
                    monitor.destination(),
                    monitor.limits(),
                    ListenKind::Mpls,
                ))
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MPLS destination does not match the selected interface",
                ))
            }
        }
    );

    define_open!(
        /// Launch one typed MPLS/IPv4/UDP canary assessment
        ///
        /// # Errors
        /// Returns launch, admission, route, encoding, or capability errors
        pub fn open_mpls_udp_probe(expected: &InterfaceInfo, probe: &MplsUdpProbe) => |expected| {
            Intent::mpls_udp_probe(probe)
        }
    );

    define_open!(
        /// Launch one typed MPLS/IPv4/TCP SYN assessment
        ///
        /// # Errors
        /// Returns launch, admission, route, encoding, or capability errors
        pub fn open_mpls_tcp_syn_probe(expected: &InterfaceInfo, probe: &MplsTcpSynProbe) => |expected| {
            Intent::mpls_tcp_syn_probe(probe)
        }
    );

    define_open!(
        /// Launch one typed MPLS/IPv4/ICMP Echo assessment
        ///
        /// # Errors
        /// Returns launch, admission, route, encoding, or capability errors
        pub fn open_mpls_icmp_echo_probe(expected: &InterfaceInfo, probe: &MplsIcmpEchoProbe) => |expected| {
            Intent::mpls_icmp_echo_probe(probe)
        }
    );

    define_open!(
        /// Launch a receive-only helper for Ethernet-media Cisco ISL frames
        ///
        /// Only the fixed Ethernet media multicast addresses are joined
        /// Use the same monitor for collection through this link
        ///
        /// # Errors
        /// Returns launch, admission, multicast membership, or capability errors
        pub fn open_isl(expected: &InterfaceInfo, monitor: &IslMonitor) => |expected| {
            listen_intent(expected, monitor.limits(), ListenKind::Isl)
        }
    );

    define_open!(
        /// Launch one helper for a fixed IPv6 Router Solicitation on the selected interface
        ///
        /// # Errors
        /// Returns launch, credential, admission, multicast membership, or capability errors
        pub fn open_router(expected: &crate::ndp::NdpInterfaceInfo, probe: &RouterProbe) => Intent::router_solicit(probe)
    );

    define_open!(
        /// Launch one helper for a fixed `DHCPv6` Solicit on the selected interface
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open_dhcpv6(expected: &crate::ndp::NdpInterfaceInfo, probe: &Dhcpv6Probe) => Intent::dhcpv6(probe)
    );

    define_open!(
        /// Launch a receive-only helper for authenticated `l2-canary` frames (`EtherType 0x88b5`)
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open_canary_listen(expected: &InterfaceInfo, monitor: &CanaryMonitor) => |expected| {
            if monitor.receiver_mac().bytes() == expected.mac() {
                Ok(Intent::canary_listen(monitor))
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "canary receiver MAC does not match the selected interface",
                ))
            }
        }
    );

    define_open!(
        /// Launch one transmit helper for an authenticated `l2-canary` frame
        ///
        /// # Errors
        /// Returns launch, credential, admission, or capability errors
        pub fn open_canary_tx(expected: &InterfaceInfo, tx: &CanaryTx) => |expected| {
            Intent::canary_tx(tx)
        }
    );
}

fn listen_intent(expected: &InterfaceInfo, limits: Limits, kind: ListenKind) -> io::Result<Intent> {
    let mac = MacAddress::new(expected.mac())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(Intent::listen(mac, limits, kind))
}
