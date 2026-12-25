//! Core intent types, acknowledgement tokens, and schedule accessors

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::Duration,
};

use l2_active::{
    Limits,
    canary::CanaryEncapsulation,
    dhcp::{
        DHCP_DISCOVER_LOAD_INTERVAL, DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope,
    },
    dot1x::RelayDestination,
    mpls::MplsProbeLabels,
    switching::vtp::{VtpEthernetVlan, VtpVersion},
};
use l2_core::MacAddress;

use super::extended::ExtendedIntentKind;

/// Explicit operator consent required before a disruptive assessment reaches the helper
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveAssessmentAcknowledgement(u8);

impl ActiveAssessmentAcknowledgement {
    /// Confirm both disruption consent and exclusive use of the selected interface
    ///
    /// # Errors
    /// Returns `PermissionDenied` unless both acknowledgements are present
    pub fn new(disruption_acknowledged: bool, dedicated_interface: bool) -> io::Result<Self> {
        if disruption_acknowledged && dedicated_interface {
            Ok(Self(1))
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "active assessment requires disruption consent and a dedicated interface",
            ))
        }
    }

    pub(crate) const fn from_validated_wire() -> Self {
        Self(1)
    }

    pub(crate) const fn wire_value(self) -> u8 {
        self.0
    }
}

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
    CanarySingleTagged { vlan: u16 },
    CanaryDoubleTagged { outer_vlan: u16, inner_vlan: u16 },
    Dot1xRelay,
}

/// Fixed multicast or unicast membership plan shared by validation and socket setup
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipPlan {
    None,
    Listen(ListenKind),
    Pvst,
    Lacp,
    Cisco,
    VrrpV6,
    Glbp,
    Pae,
    PaeAndUnicast([u8; 6]),
    Ipv6AllNodes,
    Unicast,
}

/// Shared L2/L3 addressing fields for all active MPLS probes
#[derive(Clone, Copy)]
pub struct MplsScope {
    pub destination_mac: MacAddress,
    pub labels: MplsProbeLabels,
    pub source_ip: Ipv4Addr,
    pub destination_ip: Ipv4Addr,
}

pub(super) enum FrameSchedule {
    Listen,
    Repeated { frame: Vec<u8>, count: u8 },
    Sequence(Vec<Vec<u8>>),
}

/// Only these typed operations can be reconstructed by the worker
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
        encapsulation: CanaryEncapsulation,
    },
    DtpProbe {
        domain: Vec<u8>,
        interval_ms: u16,
    },
    StpGuardProbe,
    StpTcnProbe,
    VtpAddVlanProbe {
        domain: Vec<u8>,
        revision: u32,
        vlan_id: u16,
        vlan_name: Vec<u8>,
    },
    VtpAddVlanTransaction {
        version: VtpVersion,
        domain: Vec<u8>,
        learned_revision: u32,
        updater: Ipv4Addr,
        current_vlans: Vec<VtpEthernetVlan>,
        added_vlan: VtpEthernetVlan,
    },
    VtpDeleteVlanTransaction {
        version: VtpVersion,
        domain: Vec<u8>,
        learned_revision: u32,
        updater: Ipv4Addr,
        current_vlans: Vec<VtpEthernetVlan>,
        mode: l2_active::switching::vtp::VtpDeleteMode,
    },
    CdpAdvertiseProbe {
        device: Vec<u8>,
        port: Vec<u8>,
    },
    CdpLoadProbe {
        device_prefix: Vec<u8>,
        port: Vec<u8>,
        identity_count: u8,
    },
    HsrpActiveProbe {
        source: Ipv4Addr,
        virtual_ip: Ipv4Addr,
        group: u8,
        authentication: [u8; 8],
    },
    DhcpRelease {
        client_ip: Ipv4Addr,
        server_mac: MacAddress,
        server_ip: Ipv4Addr,
        transaction: NonZeroU32,
    },
    DhcpDiscoverLoad {
        transaction_seed: NonZeroU32,
        identity_count: u8,
        clients: Vec<[u8; 6]>,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    DhcpRogueServer {
        scope: DhcpServerScope,
        lease: DhcpServerLease,
        final_response: DhcpServerFinalResponse,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    MplsUdpProbe {
        scope: MplsScope,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        canary_identity: l2_canary::CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
    },
    MplsTcpSynProbe {
        scope: MplsScope,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        sequence: u32,
    },
    MplsIcmpEchoProbe {
        scope: MplsScope,
        identifier: u16,
        sequence: u16,
    },
    Dot1xRelay {
        ingress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: Vec<u8>,
        transparent: bool,
    },
    Extended(ExtendedIntentKind),
}

/// One typed operation and the exact bytes admitted for its finite send budget
pub struct Intent {
    pub(super) kind: IntentKind,
    pub(super) source_mac: MacAddress,
    pub(super) limits: Limits,
    pub(super) frames: FrameSchedule,
}

impl Intent {
    pub(crate) const fn is_listen(&self) -> bool {
        matches!(self.frames, FrameSchedule::Listen)
    }

    pub fn frame(&self) -> &[u8] {
        match &self.frames {
            FrameSchedule::Listen => &[],
            FrameSchedule::Repeated { frame, .. } => frame,
            FrameSchedule::Sequence(frames) => frames.first().map_or(&[], Vec::as_slice),
        }
    }

    /// Return the exact typed frame authorized for one zero-based send attempt
    pub fn expected_frame(&self, attempt: u8) -> Option<&[u8]> {
        match &self.frames {
            FrameSchedule::Listen => None,
            FrameSchedule::Repeated { frame, count } => {
                (attempt < *count).then_some(frame.as_slice())
            }
            FrameSchedule::Sequence(frames) => frames.get(usize::from(attempt)).map(Vec::as_slice),
        }
    }

    pub const fn kind(&self) -> &IntentKind {
        &self.kind
    }

    pub(crate) const fn membership(&self) -> MembershipPlan {
        match &self.kind {
            IntentKind::Listen(kind) => MembershipPlan::Listen(*kind),
            IntentKind::Dot1xRelay {
                ingress_source,
                transparent: true,
                ..
            } => MembershipPlan::PaeAndUnicast(ingress_source.bytes()),
            IntentKind::Dot1x | IntentKind::Dot1xRelay { .. } => MembershipPlan::Pae,
            IntentKind::RouterSolicit { .. } => MembershipPlan::Ipv6AllNodes,
            IntentKind::DtpProbe { .. } => MembershipPlan::Listen(ListenKind::Dtp),
            IntentKind::StpGuardProbe | IntentKind::StpTcnProbe => {
                MembershipPlan::Listen(ListenKind::Stp)
            }
            IntentKind::VtpAddVlanProbe { .. }
            | IntentKind::VtpAddVlanTransaction { .. }
            | IntentKind::VtpDeleteVlanTransaction { .. } => {
                MembershipPlan::Listen(ListenKind::Vtp)
            }
            IntentKind::CdpAdvertiseProbe { .. } | IntentKind::CdpLoadProbe { .. } => {
                MembershipPlan::Listen(ListenKind::Discovery)
            }
            IntentKind::HsrpActiveProbe { group, .. } => MembershipPlan::Listen(ListenKind::Hsrp {
                group: Some(*group),
            }),
            IntentKind::DhcpDiscoverLoad { .. } => MembershipPlan::Unicast,
            IntentKind::Extended(kind) => kind.membership(),
            _ => MembershipPlan::None,
        }
    }

    pub fn unicast_memberships(&self) -> Vec<[u8; 6]> {
        match &self.kind {
            IntentKind::DhcpDiscoverLoad { clients, .. } => clients.clone(),
            IntentKind::Extended(ExtendedIntentKind::Vxlan { steps, .. }) => steps
                .iter()
                .map(|step| step.source().mac().bytes())
                .collect(),
            _ => Vec::new(),
        }
    }

    pub const fn tag(&self) -> u8 {
        match &self.kind {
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
            IntentKind::CanaryTx {
                encapsulation: CanaryEncapsulation::Untagged,
                ..
            } => 16,
            IntentKind::CanaryTx {
                encapsulation: CanaryEncapsulation::DoubleTagged { .. },
                ..
            } => 17,
            IntentKind::DtpProbe { .. } => 18,
            IntentKind::StpGuardProbe => 19,
            IntentKind::CdpAdvertiseProbe { .. } => 20,
            IntentKind::Listen(ListenKind::CanaryDoubleTagged { .. }) => 21,
            IntentKind::HsrpActiveProbe { .. } => 22,
            IntentKind::DhcpRelease { .. } => 23,
            IntentKind::StpTcnProbe => 24,
            IntentKind::VtpAddVlanProbe { .. } => 25,
            IntentKind::CdpLoadProbe { .. } => 26,
            IntentKind::MplsUdpProbe { .. } => 27,
            IntentKind::Listen(ListenKind::Dot1xRelay) => 28,
            IntentKind::Dot1xRelay { .. } => 29,
            IntentKind::MplsTcpSynProbe { .. } => 30,
            IntentKind::MplsIcmpEchoProbe { .. } => 31,
            IntentKind::CanaryTx {
                encapsulation: CanaryEncapsulation::SingleTagged { .. },
                ..
            } => 32,
            IntentKind::Listen(ListenKind::CanarySingleTagged { .. }) => 33,
            IntentKind::VtpAddVlanTransaction { .. } => 34,
            IntentKind::VtpDeleteVlanTransaction { .. } => 35,
            IntentKind::DhcpDiscoverLoad { .. } => 36,
            IntentKind::DhcpRogueServer { .. } => 37,
            IntentKind::Extended(kind) => kind.tag(),
        }
    }

    pub fn profile(&self) -> u16 {
        match &self.kind {
            IntentKind::Listen(ListenKind::Vrrp { vrid }) => {
                (*vrid).map_or(0, |value| u16::from(value.get()))
            }
            IntentKind::Listen(ListenKind::Hsrp { group }) => {
                (*group).map_or(0, |value| u16::from(value) + 1)
            }
            IntentKind::HsrpActiveProbe { group, .. } => u16::from(*group) + 1,
            _ => 0,
        }
    }

    pub const fn limits(&self) -> Limits {
        self.limits
    }

    pub fn max_sends(&self) -> u8 {
        match &self.frames {
            FrameSchedule::Listen => 0,
            FrameSchedule::Repeated { count, .. } => *count,
            FrameSchedule::Sequence(frames) => u8::try_from(frames.len()).unwrap_or(u8::MAX),
        }
    }

    pub(crate) const fn is_mandatory_cleanup_attempt(&self, sent_count: u8, attempt: u8) -> bool {
        sent_count > 0
            && matches!(
                (&self.kind, attempt),
                (IntentKind::Extended(ExtendedIntentKind::RaGuard { .. }), 2)
                    | (
                        IntentKind::Extended(
                            ExtendedIntentKind::TaggedArp { .. }
                                | ExtendedIntentKind::NeighborOverride { .. },
                        ),
                        1
                    )
            )
    }

    pub fn minimum_send_interval(&self) -> Duration {
        match &self.kind {
            IntentKind::DtpProbe { interval_ms, .. } => {
                Duration::from_millis(u64::from(*interval_ms))
            }
            IntentKind::StpGuardProbe => l2_active::stp::STP_GUARD_INTERVAL,
            IntentKind::CdpAdvertiseProbe { .. } => l2_active::discovery::CDP_PROBE_INTERVAL,
            IntentKind::HsrpActiveProbe { .. } => l2_active::first_hop::hsrp::HSRP_ACTIVE_INTERVAL,
            IntentKind::StpTcnProbe => l2_active::stp::STP_TCN_INTERVAL,
            IntentKind::VtpAddVlanProbe { .. } => l2_active::switching::vtp::VTP_ADD_INTERVAL,
            IntentKind::CdpLoadProbe { .. } => l2_active::discovery::CDP_LOAD_INTERVAL,
            IntentKind::VtpAddVlanTransaction { .. }
            | IntentKind::VtpDeleteVlanTransaction { .. } => {
                l2_active::switching::vtp::VTP_DATABASE_INTERVAL
            }
            IntentKind::DhcpDiscoverLoad { .. } => DHCP_DISCOVER_LOAD_INTERVAL,
            IntentKind::Extended(kind) => kind.minimum_send_interval(),
            _ => Duration::ZERO,
        }
    }

    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }
}
