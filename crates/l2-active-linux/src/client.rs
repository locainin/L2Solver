use crate::{
    InterfaceInfo, InterfaceSelector,
    channel::{Channel, Peer},
    intent::{ActiveAssessmentAcknowledgement, Intent, IntentKind, ListenKind, MplsScope},
    packet::errno,
    wire::{self, Reader, Writer},
};
use l2_active::{
    ActiveLink, ArpProbe, Limits, NdpProbe, NeighborOverrideAssessment, PreSendUsage, ReceiveEvent,
    canary::{CanaryEncapsulation, CanaryMonitor, CanaryTx},
    dhcp::{DhcpDiscoverLoadProbe, DhcpProbe, DhcpReleaseProbe, DhcpRogueServerProbe},
    dhcpv6::{Dhcpv6Probe, Dhcpv6ShieldAssessment},
    discovery::{CdpAdvertiseProbe, CdpLoadProbe, CdpRefreshProbe, DcbxProbe, LldpMedProbe},
    dot1q::{ProviderQinQMonitor, ProviderQinQProbe, TaggedArpAssessment},
    dot1x::{Dot1xProbe, Dot1xRelayProbe, EapolKeyMonitor, EapolKeyRelayProbe, RelayDestination},
    first_hop::{
        glbp::{GlbpMonitor, GlbpProbe},
        hsrp::HsrpAdvertisementProbe,
        hsrp::{HsrpActiveProbe, HsrpMonitor},
        vrrp::{VrrpMonitor, VrrpV3Probe},
    },
    isl::{IslCanaryProbe, IslMonitor},
    lacp::LacpProbe,
    mka::MkaPostureProbe,
    mpls::{MplsIcmpEchoProbe, MplsMonitor, MplsProbeLabels, MplsTcpSynProbe, MplsUdpProbe},
    pagp::PagpProbe,
    pppoe::PppoeDiscoveryProbe,
    router::{RaGuardAssessment, RouterProbe},
    stp::{MstpProbe, PvstProbe, StpAlternateProbe, StpGuardProbe, StpLoadProbe, StpTcnProbe},
    switching::{
        dtp::{DtpMonitor, DtpProbe},
        vtp::{
            VtpAddVlanProbe, VtpAddVlanTransactionProbe, VtpDatabaseRequestProbe,
            VtpDatabaseSnapshot, VtpDeleteVlanProbe, VtpEthernetVlan, VtpMonitor, VtpVersion,
        },
    },
    udld::UdldProbe,
    vxlan::VxlanProbe,
};
use l2_capture::{
    CaptureMetadata, CapturedFrame, Direction, FcsStatus, InterfaceId, LinuxInterfaceIdentity,
    VlanAuxData,
};
use l2_onpath::MacAddress;
use nix::{fcntl::OFlag, poll::PollFlags, unistd::pipe2};
use std::{
    io,
    net::Ipv4Addr,
    os::fd::OwnedFd,
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

#[cfg(test)]
#[path = "../tests/client/process.rs"]
mod tests;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_RESERVE: Duration = Duration::from_secs(2);
const RECEIVE_SLICE: Duration = Duration::from_millis(40);

/// One explicitly admitted operation executed by the active helper
///
/// The host must not ignore `SIGCHLD` or set `SA_NOCLDWAIT`, and no other
/// waiter may reap helper children. Keep this policy while helpers or their
/// asynchronous cleanup are active. The ignored-signal case is checked at
/// launch; other violations cannot be detected reliably
pub struct HelperLink {
    channel: Channel,
    control: Option<OwnedFd>,
    child: Option<Child>,
    lease: Option<crate::reaper::Lease>,
    intent: Intent,
    identity: LinuxInterfaceIdentity,
    deadline: Instant,
    send_confirmations: u8,
    poisoned: bool,
    signalled: bool,
}

impl std::fmt::Debug for HelperLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HelperLink")
            .field("identity", &self.identity)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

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

mod extended_plan_sealed {
    pub trait Sealed {}
}

/// A core plan with a closed, independently reconstructed Linux helper operation
///
/// This trait is sealed. Only plans explicitly implemented in this crate can cross the privileged
/// boundary; downstream code cannot turn an arbitrary frame type into a helper operation.
pub trait ExtendedPlan: extended_plan_sealed::Sealed {
    #[doc(hidden)]
    fn open_helper(
        &self,
        executable: &Path,
        selector: &InterfaceSelector,
        expected: &InterfaceInfo,
        acknowledgement: Option<ActiveAssessmentAcknowledgement>,
        requested_deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<HelperLink>;
}

macro_rules! extended_plan {
    (consented $plan:ty, $intent:ident, $label:literal) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &self,
                executable: &Path,
                selector: &InterfaceSelector,
                expected: &InterfaceInfo,
                acknowledgement: Option<ActiveAssessmentAcknowledgement>,
                requested_deadline: Instant,
                cancelled: &AtomicBool,
            ) -> io::Result<HelperLink> {
                let acknowledgement = acknowledgement.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        concat!($label, " requires active-assessment acknowledgement"),
                    )
                })?;
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    Intent::$intent(self, acknowledgement),
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
    (consented_ifmac $plan:ty, $intent:ident, $label:literal) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &self,
                executable: &Path,
                selector: &InterfaceSelector,
                expected: &InterfaceInfo,
                acknowledgement: Option<ActiveAssessmentAcknowledgement>,
                requested_deadline: Instant,
                cancelled: &AtomicBool,
            ) -> io::Result<HelperLink> {
                let acknowledgement = acknowledgement.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        concat!($label, " requires active-assessment acknowledgement"),
                    )
                })?;
                let interface_source = MacAddress::new(expected.mac()).map_err(io::Error::other)?;
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    Intent::$intent(self, interface_source, acknowledgement),
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
    (consented_ifmac_first $plan:ty, $intent:ident, $label:literal) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &self,
                executable: &Path,
                selector: &InterfaceSelector,
                expected: &InterfaceInfo,
                acknowledgement: Option<ActiveAssessmentAcknowledgement>,
                requested_deadline: Instant,
                cancelled: &AtomicBool,
            ) -> io::Result<HelperLink> {
                let acknowledgement = acknowledgement.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        concat!($label, " requires active-assessment acknowledgement"),
                    )
                })?;
                let interface_source = MacAddress::new(expected.mac()).map_err(io::Error::other)?;
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    Intent::$intent(interface_source, self, acknowledgement),
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
    (unconsented $plan:ty, $intent:ident, $message:literal) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &self,
                executable: &Path,
                selector: &InterfaceSelector,
                expected: &InterfaceInfo,
                acknowledgement: Option<ActiveAssessmentAcknowledgement>,
                requested_deadline: Instant,
                cancelled: &AtomicBool,
            ) -> io::Result<HelperLink> {
                if acknowledgement.is_some() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, $message));
                }
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    Intent::$intent(self),
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
    (unconsented_const $plan:ty, $intent:ident, $message:literal) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &self,
                executable: &Path,
                selector: &InterfaceSelector,
                expected: &InterfaceInfo,
                acknowledgement: Option<ActiveAssessmentAcknowledgement>,
                requested_deadline: Instant,
                cancelled: &AtomicBool,
            ) -> io::Result<HelperLink> {
                if acknowledgement.is_some() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, $message));
                }
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    Ok(Intent::$intent(self)),
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
    (unconsented_ifmac $plan:ty, $intent:ident, $message:literal) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &self,
                executable: &Path,
                selector: &InterfaceSelector,
                expected: &InterfaceInfo,
                acknowledgement: Option<ActiveAssessmentAcknowledgement>,
                requested_deadline: Instant,
                cancelled: &AtomicBool,
            ) -> io::Result<HelperLink> {
                if acknowledgement.is_some() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, $message));
                }
                let interface_source = MacAddress::new(expected.mac()).map_err(io::Error::other)?;
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    Ok(Intent::$intent(interface_source, self)),
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
}

extended_plan!(consented StpLoadProbe, stp_load, "STP load assessment");
extended_plan!(consented RaGuardAssessment, ra_guard, "RA Guard assessment");
extended_plan!(consented Dhcpv6ShieldAssessment, dhcpv6_shield, "DHCPv6 Shield assessment");
extended_plan!(consented NeighborOverrideAssessment, neighbor_override, "neighbor override assessment");
extended_plan!(consented TaggedArpAssessment, tagged_arp, "tagged ARP assessment");
extended_plan!(consented ProviderQinQProbe, provider_qinq_probe, "provider-QinQ assessment");
extended_plan!(consented VxlanProbe, vxlan, "VXLAN assessment");
extended_plan!(consented IslCanaryProbe, isl_canary, "ISL canary assessment");
extended_plan!(consented StpAlternateProbe, stp_alternate, "STP alternate-role assessment");
extended_plan!(consented MstpProbe, mstp, "MSTP assessment");
extended_plan!(consented PvstProbe, pvst, "PVST assessment");
extended_plan!(consented CdpRefreshProbe, cdp_refresh, "CDP refresh assessment");
extended_plan!(consented LldpMedProbe, lldp_med, "LLDP-MED assessment");
extended_plan!(consented DcbxProbe, dcbx, "DCBX assessment");
extended_plan!(consented LacpProbe, lacp, "LACP assessment");
extended_plan!(consented PagpProbe, pagp, "PAgP assessment");
extended_plan!(consented UdldProbe, udld, "UDLD assessment");
extended_plan!(consented MkaPostureProbe, mka_posture, "MKA posture trigger");
extended_plan!(consented GlbpProbe, glbp_probe, "GLBP assessment");
extended_plan!(consented VtpDatabaseRequestProbe, vtp_database_request, "VTP database acquisition");
extended_plan!(consented_ifmac HsrpAdvertisementProbe, hsrp_advertisement, "HSRP advertisement assessment");
extended_plan!(consented_ifmac VrrpV3Probe, vrrp_v3, "VRRPv3 assessment");
extended_plan!(consented_ifmac_first EapolKeyRelayProbe, eapol_key_relay, "EAPOL-Key relay");
extended_plan!(unconsented PppoeDiscoveryProbe, pppoe_discovery, "PPPoE discovery does not accept disruptive-operation acknowledgement");
extended_plan!(unconsented_const ProviderQinQMonitor, provider_qinq_monitor, "provider-QinQ monitoring does not accept disruptive-operation acknowledgement");
extended_plan!(unconsented_ifmac GlbpMonitor, glbp_monitor, "GLBP monitoring does not accept disruptive-operation acknowledgement");
extended_plan!(unconsented_ifmac EapolKeyMonitor, eapol_key_monitor, "EAPOL-Key monitoring does not accept active-assessment acknowledgement");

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

    fn open_operation(
        executable: &Path,
        selector: &InterfaceSelector,
        expected: &InterfaceInfo,
        intent: io::Result<Intent>,
        requested_deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<Self> {
        let intent = intent?;
        if cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        let encoded_deadline =
            crate::deadline::encode_deadline(requested_deadline, intent.limits().timeout())?;
        let admitted_deadline = crate::deadline::decode_deadline(encoded_deadline)?;
        if expected.name() != selector.name() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface snapshot does not match the selection",
            ));
        }
        let lease = crate::reaper::reserve()?;
        let uid = nix::unistd::getuid().as_raw();
        let (mut channel, child_channel) = Channel::pair(Peer { pid: 0, uid })?;
        let (control_read, control_write) =
            pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).map_err(errno)?;
        let child = helper_command(executable)
            .stdin(Stdio::from(child_channel))
            .stdout(Stdio::from(control_read))
            .stderr(Stdio::null())
            .spawn()?;
        channel.set_peer(Peer {
            pid: child.id(),
            uid,
        });
        let mut link = Self {
            channel,
            control: Some(control_write),
            child: Some(child),
            lease: Some(lease),
            intent,
            identity: expected.identity(),
            deadline: admitted_deadline,
            send_confirmations: 0,
            poisoned: false,
            signalled: false,
        };
        let request = open_record(selector, expected, &link.intent, encoded_deadline)?;
        let startup_deadline = admitted_deadline.min(Instant::now() + STARTUP_TIMEOUT);
        let response = link.exchange(&request, startup_deadline, Some(cancelled))?;
        link.deadline = expect_open(
            &response,
            link.intent.tag(),
            link.intent.profile(),
            link.intent.frame(),
            encoded_deadline,
            link.deadline,
        )?;
        if cancelled.load(Ordering::Acquire) {
            link.cancel();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        Ok(link)
    }

    /// Return the admitted deadline shared by startup and protocol collection
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Close the worker's packet socket and wait for successful process exit
    ///
    /// # Errors
    /// Returns an error when closure or worker termination cannot be confirmed
    pub fn close(mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other(
                "helper closure was not confirmed after a channel failure",
            ));
        }
        let deadline = Instant::now() + RESPONSE_RESERVE;
        self.channel.send(&[wire::CLOSE], deadline)?;
        let response = self.channel.receive(deadline)?;
        expect_ok(&response)?;
        drop(self.control.take());
        loop {
            let Some(child) = self.child.as_mut() else {
                return Err(io::Error::other("helper process is missing"));
            };
            if let Some(status) = child.try_wait()? {
                self.child.take();
                if status.success() {
                    return Ok(());
                }
                return Err(io::Error::other("active helper exited unsuccessfully"));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "helper termination was not confirmed",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn cancel(&mut self) {
        if !self.signalled {
            if let Some(control) = &self.control {
                let _ignored = nix::unistd::write(control, b"c");
            }
            self.signalled = true;
        }
    }

    fn exchange(
        &mut self,
        request: &[u8],
        deadline: Instant,
        cancelled: Option<&AtomicBool>,
    ) -> io::Result<Vec<u8>> {
        if self.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "active helper channel is unusable",
            ));
        }
        if cancelled.is_some_and(|token| token.load(Ordering::Acquire)) {
            self.cancel();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        if let Err(error) = self.channel.send(request, deadline) {
            self.poisoned = true;
            return Err(error);
        }
        loop {
            if cancelled.is_some_and(|token| token.load(Ordering::Acquire)) {
                self.cancel();
                if request.first() == Some(&wire::OPEN) {
                    self.poisoned = true;
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "operation cancelled",
                    ));
                }
            }
            match self.channel.try_receive(deadline) {
                Ok(Some(record)) => return Ok(record),
                Ok(None) => {}
                Err(error) => {
                    if error.kind() == io::ErrorKind::TimedOut {
                        self.cancel();
                    }
                    self.poisoned = true;
                    return Err(error);
                }
            }
            if let Err(error) = self.channel.wait(PollFlags::POLLIN, deadline) {
                self.cancel();
                self.poisoned = true;
                return Err(error);
            }
        }
    }
    fn query<T>(
        &mut self,
        opcode: u8,
        expected_reply: u8,
        parse: impl FnOnce(&mut Reader<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let response = self.exchange(&[opcode], Instant::now() + RESPONSE_RESERVE, None)?;
        let mut reader = Reader::new(&response);
        match reader.u8()? {
            wire::ERROR => Err(wire::read_error(&mut reader)?),
            tag if tag == expected_reply => {
                let value = parse(&mut reader)?;
                reader.finish()?;
                Ok(value)
            }
            _ => Err(wire::invalid_record()),
        }
    }
}

fn listen_intent(expected: &InterfaceInfo, limits: Limits, kind: ListenKind) -> io::Result<Intent> {
    let mac = MacAddress::new(expected.mac())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(Intent::listen(mac, limits, kind))
}

fn helper_command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    // Terminal signals reach the frontend; cancellation reaches the helper by pipe
    command.env_clear().process_group(0);
    command
}

fn receive_deadline(deadline: Instant) -> io::Result<Option<u64>> {
    match crate::deadline::encode_deadline(deadline, RECEIVE_SLICE) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(None),
        Err(error) => Err(error),
    }
}

impl ActiveLink for HelperLink {
    fn interface(&self) -> LinuxInterfaceIdentity {
        self.identity
    }

    fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
        self.query(wire::PRE_SEND, wire::USAGE, |reader| match reader.u8()? {
            0 => Ok(None),
            1 => Ok(Some(PreSendUsage::new(reader.u32()?, reader.u64()?))),
            _ => Err(wire::invalid_record()),
        })
    }

    fn send(&mut self, frame: &[u8], deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
        if self.intent.is_listen() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame differs from the admitted request",
            ));
        }
        let attempt = if self.intent.expected_frame(self.send_confirmations) == Some(frame) {
            self.send_confirmations
        } else if matches!(
            self.intent.kind(),
            IntentKind::Extended(crate::intent::ExtendedIntentKind::RaGuard { .. })
        ) && self.send_confirmations == 1
            && self.intent.expected_frame(2) == Some(frame)
        {
            2
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame differs from the admitted request",
            ));
        };
        let deadline = deadline.min(self.deadline);
        // The worker consumes authorization before entering the kernel. Carry
        // the caller's confirmed index so a failed kernel send cannot make a
        // retry silently advance to the next frame in a typed sequence.
        let encoded = crate::deadline::encode_deadline(deadline, l2_active::MAX_TIMEOUT)?;
        let [d0, d1, d2, d3, d4, d5, d6, d7] = encoded.to_be_bytes();
        let request = [wire::SEND, attempt, d0, d1, d2, d3, d4, d5, d6, d7];
        let response = self.exchange(&request, deadline + RESPONSE_RESERVE, Some(cancelled))?;
        expect_ok(&response)?;
        // Preserve every worker-confirmed send even after the operation deadline
        self.send_confirmations = attempt.saturating_add(1);
        Ok(())
    }

    fn receive(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
        max_bytes: usize,
    ) -> io::Result<ReceiveEvent> {
        if max_bytes == 0 || max_bytes > l2_capture::MAX_FRAME_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid capture byte allowance",
            ));
        }
        let max_bytes_u32 = u32::try_from(max_bytes).map_err(io::Error::other)?;
        let [m0, m1, m2, m3] = max_bytes_u32.to_be_bytes();
        loop {
            if cancelled.load(Ordering::Acquire) {
                self.cancel();
                return Ok(ReceiveEvent::Cancelled);
            }
            if let Some(status) =
                crate::direct::deadline_status(Instant::now(), deadline, self.deadline)
            {
                return Ok(status);
            }
            let effective = deadline.min(self.deadline);
            let Some(encoded) = receive_deadline(effective)? else {
                return Ok(if self.deadline < deadline {
                    ReceiveEvent::BackendTimedOut
                } else {
                    ReceiveEvent::TimedOut
                });
            };
            let [d0, d1, d2, d3, d4, d5, d6, d7] = encoded.to_be_bytes();
            let request = [
                wire::RECEIVE,
                d0,
                d1,
                d2,
                d3,
                d4,
                d5,
                d6,
                d7,
                m0,
                m1,
                m2,
                m3,
            ];
            let response =
                self.exchange(&request, effective + RESPONSE_RESERVE, Some(cancelled))?;
            let mut reader = Reader::new(&response);
            match reader.u8()? {
                wire::FRAME => {
                    // IPC scheduling cannot turn a late read into timely evidence
                    crate::deadline::ensure_before(effective)?;
                    return decode_frame(&mut reader, self.identity, max_bytes)
                        .map(ReceiveEvent::Frame);
                }
                wire::TIMEOUT => reader.finish()?,
                wire::FINAL_TIMEOUT => {
                    reader.finish()?;
                    return Ok(ReceiveEvent::BackendTimedOut);
                }
                wire::CANCELLED => {
                    reader.finish()?;
                    return Ok(ReceiveEvent::Cancelled);
                }
                wire::DOWN => {
                    reader.finish()?;
                    return Ok(ReceiveEvent::InterfaceDown);
                }
                wire::ERROR => return Err(wire::read_error(&mut reader)?),
                _ => return Err(wire::invalid_record()),
            }
        }
    }

    fn capture_loss(&mut self) -> io::Result<Option<u64>> {
        self.query(wire::LOSS, wire::STATS, |reader| match reader.u8()? {
            0 => Ok(None),
            1 => Ok(Some(reader.u64()?)),
            _ => Err(wire::invalid_record()),
        })
    }

    fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
        self.query(wire::BACKLOG, wire::BACKLOG_RESULT, |reader| {
            match reader.u8()? {
                0 => Ok(None),
                1 => Ok(Some(false)),
                2 => Ok(Some(true)),
                _ => Err(wire::invalid_record()),
            }
        })
    }
}

impl Drop for HelperLink {
    fn drop(&mut self) {
        self.cancel();
        if let Some(mut child) = self.child.take() {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Err(error) if error.raw_os_error() == Some(nix::libc::ECHILD) => {
                    // The PID may be reused, so retain the handle without probing it again
                    if let Some(lease) = self.lease.take() {
                        crate::reaper::retain_unwaitable(child, lease);
                    }
                    return;
                }
                _ => {
                    #[cfg(not(test))]
                    let _ignored = child.kill();
                    #[cfg(test)]
                    let _ignored = tests::kill_during_drop(&mut child);
                }
            }
            // A single bounded reaper keeps the slot until exit is observed
            if let Some(lease) = self.lease.take() {
                crate::reaper::submit(child, lease);
            }
        }
    }
}

pub fn open_record(
    selector: &InterfaceSelector,
    expected: &InterfaceInfo,
    intent: &Intent,
    deadline: u64,
) -> io::Result<Vec<u8>> {
    let mut writer = Writer::with_capacity(wire::OPEN, 128)?;
    writer.u8(wire::VERSION);
    writer.u8(intent.tag());
    writer.u8_bytes(selector.name().as_bytes())?;
    wire::write_identity(&mut writer, expected.identity());
    wire::write_vlan(&mut writer, expected.vlan());
    writer.bytes(&intent.source_mac().bytes());
    writer.u16(intent.profile());
    write_open_kind(&mut writer, intent.kind())?;
    writer.u32(u32::try_from(intent.limits().timeout().as_millis()).map_err(io::Error::other)?);
    writer.u32(intent.limits().max_received_packets());
    writer.u64(intent.limits().max_received_bytes());
    writer.u64(deadline);
    Ok(writer.finish())
}

fn write_vtp_transaction_header(
    writer: &mut Writer,
    version: VtpVersion,
    domain: &[u8],
    learned_revision: u32,
    updater: Ipv4Addr,
    vlans: &[VtpEthernetVlan],
) -> io::Result<()> {
    writer.u8(match version {
        VtpVersion::One => 1,
        VtpVersion::Two => 2,
    });
    writer.u8_bytes(domain)?;
    writer.u32(learned_revision);
    writer.ipv4(updater);
    writer.u8(u8::try_from(vlans.len()).map_err(io::Error::other)?);
    for vlan in vlans {
        write_vtp_vlan(writer, vlan)?;
    }
    Ok(())
}

fn write_vtp_vlan(writer: &mut Writer, vlan: &VtpEthernetVlan) -> io::Result<()> {
    writer.u16(vlan.id());
    writer.u8(vlan.status());
    writer.u8(vlan.vlan_type());
    writer.u16(vlan.mtu());
    writer.u32(vlan.said());
    writer.u8_bytes(vlan.name())?;
    writer.u8(u8::try_from(vlan.tlvs().len()).map_err(io::Error::other)?);
    for tlv in vlan.tlvs() {
        writer.u8(tlv.tag);
        writer.u8(u8::try_from(tlv.values.len()).map_err(io::Error::other)?);
        for value in &tlv.values {
            writer.u16(*value);
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive typed helper serializer is intentionally centralized"
)]
pub fn write_open_kind(writer: &mut Writer, kind: &IntentKind) -> io::Result<()> {
    match kind {
        IntentKind::Arp { source, target } => {
            writer.ipv4(*source);
            writer.ipv4(*target);
        }
        IntentKind::Dhcp { transaction } => writer.u32(transaction.get()),
        IntentKind::Ndp {
            source,
            prefix_len,
            target,
        } => {
            writer.ipv6(*source);
            writer.u8(*prefix_len);
            writer.ipv6(*target);
        }
        IntentKind::Listen(ListenKind::CanaryDoubleTagged {
            outer_vlan,
            inner_vlan,
        }) => {
            writer.u16(*outer_vlan);
            writer.u16(*inner_vlan);
        }
        IntentKind::Listen(ListenKind::CanarySingleTagged { vlan }) => writer.u16(*vlan),
        IntentKind::Listen(_) => {}
        IntentKind::Dot1x | IntentKind::StpGuardProbe | IntentKind::StpTcnProbe => writer.u8(1),
        IntentKind::RouterSolicit { source } => writer.ipv6(*source),
        IntentKind::Dhcpv6 {
            source,
            transaction,
        } => {
            writer.ipv6(*source);
            writer.bytes(transaction);
        }
        IntentKind::CanaryTx {
            destination,
            payload,
            encapsulation,
        } => {
            writer.bytes(destination);
            writer.bytes(payload);
            match encapsulation {
                CanaryEncapsulation::Untagged => {}
                CanaryEncapsulation::SingleTagged { vlan } => {
                    writer.u8(1);
                    writer.u16(*vlan);
                }
                CanaryEncapsulation::DoubleTagged {
                    outer_vlan,
                    inner_vlan,
                } => {
                    writer.u8(1);
                    writer.u16(*outer_vlan);
                    writer.u16(*inner_vlan);
                }
            }
        }
        IntentKind::DtpProbe {
            domain,
            interval_ms,
        } => {
            writer.u8_bytes(domain)?;
            writer.u16(*interval_ms);
            writer.u8(1);
        }
        IntentKind::CdpAdvertiseProbe { device, port } => {
            writer.u8_bytes(device)?;
            writer.u8_bytes(port)?;
            writer.u8(1);
        }
        IntentKind::CdpLoadProbe {
            device_prefix,
            port,
            identity_count,
        } => {
            writer.u8_bytes(device_prefix)?;
            writer.u8_bytes(port)?;
            writer.u8(*identity_count);
            writer.u8(1);
        }
        IntentKind::HsrpActiveProbe {
            source,
            virtual_ip,
            group,
            authentication,
        } => {
            writer.ipv4(*source);
            writer.ipv4(*virtual_ip);
            writer.u8(*group);
            writer.bytes(authentication);
            writer.u8(1);
        }
        IntentKind::DhcpRelease {
            client_ip,
            server_mac,
            server_ip,
            transaction,
        } => {
            writer.ipv4(*client_ip);
            writer.bytes(&server_mac.bytes());
            writer.ipv4(*server_ip);
            writer.u32(transaction.get());
            writer.u8(1);
        }
        IntentKind::DhcpDiscoverLoad {
            transaction_seed,
            identity_count,
            acknowledgement,
            ..
        } => {
            writer.u32(transaction_seed.get());
            writer.u8(*identity_count);
            writer.u8(acknowledgement.wire_value());
        }
        IntentKind::DhcpRogueServer {
            scope,
            lease,
            final_response,
            acknowledgement,
        } => {
            writer.bytes(&scope.server_mac().bytes());
            writer.ipv4(scope.server_ip());
            writer.bytes(&scope.client_mac().bytes());
            writer.u32(scope.transaction().get());
            writer.ipv4(lease.address());
            writer.ipv4(lease.subnet_mask());
            writer.ipv4(lease.router());
            writer.ipv4(lease.dns_server());
            writer.u32(lease.lease_seconds());
            writer.u32(lease.renew_seconds());
            writer.u8_bytes(lease.domain().as_bytes())?;
            writer.u8(match final_response {
                l2_active::dhcp::DhcpServerFinalResponse::Ack => 1,
                l2_active::dhcp::DhcpServerFinalResponse::Nak => 2,
            });
            writer.u8(acknowledgement.wire_value());
        }
        IntentKind::Dot1xRelay {
            ingress_source,
            destination,
            version,
            eap,
            transparent,
        } => {
            writer.bytes(&ingress_source.bytes());
            match destination {
                RelayDestination::PaeGroup => writer.u8(0),
                RelayDestination::Unicast(mac) => {
                    writer.u8(1);
                    writer.bytes(&mac.bytes());
                }
            }
            writer.u8(*version);
            writer.u16(u16::try_from(eap.len()).map_err(io::Error::other)?);
            writer.bytes(eap);
            writer.bool(*transparent);
            writer.u8(1);
        }
        IntentKind::VtpAddVlanProbe {
            domain,
            revision,
            vlan_id,
            vlan_name,
        } => {
            writer.u8_bytes(domain)?;
            writer.u32(*revision);
            writer.u16(*vlan_id);
            writer.u8_bytes(vlan_name)?;
            writer.u8(1);
        }
        IntentKind::VtpAddVlanTransaction {
            version,
            domain,
            learned_revision,
            updater,
            current_vlans,
            added_vlan,
        } => {
            write_vtp_transaction_header(
                writer,
                *version,
                domain,
                *learned_revision,
                *updater,
                current_vlans,
            )?;
            write_vtp_vlan(writer, added_vlan)?;
            writer.u8(1);
        }
        IntentKind::VtpDeleteVlanTransaction {
            version,
            domain,
            learned_revision,
            updater,
            current_vlans,
            mode,
        } => {
            write_vtp_transaction_header(
                writer,
                *version,
                domain,
                *learned_revision,
                *updater,
                current_vlans,
            )?;
            match mode {
                l2_active::switching::vtp::VtpDeleteMode::One(id) => {
                    writer.u8(1);
                    writer.u16(*id);
                }
                l2_active::switching::vtp::VtpDeleteMode::AllUserVlans => writer.u8(2),
            }
            writer.u8(1);
        }
        IntentKind::MplsUdpProbe {
            scope,
            source_port,
            destination_port,
            canary_identity,
            payload,
        } => {
            write_mpls_scope(writer, *scope);
            writer.u16(source_port.get());
            writer.u16(destination_port.get());
            writer.bytes(canary_identity.run_id().as_bytes());
            writer.bytes(canary_identity.source_agent_id().as_bytes());
            writer.bytes(canary_identity.destination_agent_id().as_bytes());
            writer.bytes(payload);
            writer.u8(1);
        }
        IntentKind::MplsTcpSynProbe {
            scope,
            source_port,
            destination_port,
            sequence,
        } => {
            write_mpls_scope(writer, *scope);
            writer.u16(source_port.get());
            writer.u16(destination_port.get());
            writer.u32(*sequence);
            writer.u8(1);
        }
        IntentKind::MplsIcmpEchoProbe {
            scope,
            identifier,
            sequence,
        } => {
            write_mpls_scope(writer, *scope);
            writer.u16(*identifier);
            writer.u16(*sequence);
            writer.u8(1);
        }
        IntentKind::Extended(kind) => kind.write_open(writer)?,
    }
    Ok(())
}

fn write_mpls_scope(writer: &mut Writer, scope: MplsScope) {
    writer.bytes(&scope.destination_mac.bytes());
    match scope.labels {
        MplsProbeLabels::Single(label) => {
            writer.u8(1);
            writer.u32(label);
        }
        MplsProbeLabels::Double { outer, inner } => {
            writer.u8(2);
            writer.u32(outer);
            writer.u32(inner);
        }
    }
    writer.ipv4(scope.source_ip);
    writer.ipv4(scope.destination_ip);
}

fn expect_ok(record: &[u8]) -> io::Result<()> {
    let mut reader = Reader::new(record);
    match reader.u8()? {
        wire::OK => reader.finish(),
        wire::ERROR => Err(wire::read_error(&mut reader)?),
        _ => Err(wire::invalid_record()),
    }
}

fn expect_open(
    record: &[u8],
    expected_tag: u8,
    expected_profile: u16,
    expected: &[u8],
    requested_deadline: u64,
    client_deadline: Instant,
) -> io::Result<Instant> {
    let mut reader = Reader::new(record);
    match reader.u8()? {
        wire::OK => {
            if reader.u8()? != expected_tag {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper admitted a different operation",
                ));
            }
            if reader.u16()? != expected_profile {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper admitted a different listener selection",
                ));
            }
            let length = usize::from(reader.u16()?);
            let actual = reader.take(length)?;
            if actual != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper reconstructed a different request",
                ));
            }
            let admitted_deadline = reader.u64()?;
            reader.finish()?;
            if admitted_deadline == 0 || admitted_deadline > requested_deadline {
                return Err(wire::invalid_record());
            }
            let admitted =
                client_deadline.min(crate::deadline::decode_deadline(admitted_deadline)?);
            crate::deadline::ensure_before(admitted)?;
            Ok(admitted)
        }
        wire::ERROR => Err(wire::read_error(&mut reader)?),
        _ => Err(wire::invalid_record()),
    }
}

fn decode_frame(
    reader: &mut Reader<'_>,
    identity: LinuxInterfaceIdentity,
    max_bytes: usize,
) -> io::Result<CapturedFrame> {
    let source_matches = reader.bool()?;
    let direction = match reader.u8()? {
        0 => Direction::Unknown,
        1 => Direction::Inbound,
        2 => Direction::Outbound,
        _ => return Err(wire::invalid_record()),
    };
    let vlan = match reader.u8()? {
        0 => None,
        1 => Some(VlanAuxData {
            tpid: reader.u16()?,
            tci: reader.u16()?,
        }),
        _ => return Err(wire::invalid_record()),
    };
    let original_len = reader.u32()?;
    let bytes = reader.rest()?;
    if bytes.len() > max_bytes {
        return Err(wire::invalid_record());
    }
    let mut metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: identity.ifindex(),
        },
        original_len,
        None,
        None,
        direction,
        vlan,
        FcsStatus::Unknown,
    );
    if source_matches {
        metadata = metadata.with_linux_interface(identity);
    }
    CapturedFrame::new(crate::buffer::copy(bytes)?, metadata)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
