#[cfg(test)]
#[path = "../tests/intent/fixture.rs"]
mod test_fixture;

#[cfg(test)]
#[path = "../tests/intent/dhcp.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/intent/ndp.rs"]
mod ndp_tests;

#[cfg(test)]
#[path = "../tests/intent/dot1x.rs"]
mod dot1x_tests;

#[cfg(test)]
#[path = "../tests/intent/canary.rs"]
mod canary_tests;

#[cfg(test)]
#[path = "../tests/intent/dtp.rs"]
mod dtp_probe_tests;

#[cfg(test)]
#[path = "../tests/intent/stp.rs"]
mod stp_probe_tests;

#[cfg(test)]
#[path = "../tests/intent/cdp.rs"]
mod cdp_probe_tests;

#[cfg(test)]
#[path = "../tests/intent/hsrp.rs"]
mod hsrp_probe_tests;

#[cfg(test)]
#[path = "../tests/intent/dhcp_release.rs"]
mod dhcp_release_tests;

#[cfg(test)]
#[path = "../tests/intent/dhcp_active.rs"]
mod dhcp_active_tests;

#[cfg(test)]
#[path = "../tests/intent/mpls.rs"]
mod mpls_probe_tests;

#[cfg(test)]
#[path = "../tests/intent/vtp.rs"]
mod vtp_probe_tests;

#[cfg(test)]
#[path = "../tests/intent/extended.rs"]
mod extended_tests;

mod extended;

pub use extended::{
    ExtendedIntentKind, VrrpFamily, decode_open as decode_extended_open, tags_for_capability,
};

use crate::{InterfaceInfo, select_arp_source, select_ipv4_source};
use l2_active::{
    ArpProbe, Limits, NdpProbe,
    canary::{CanaryEncapsulation, CanaryMonitor, CanaryTx},
    dhcp::DhcpProbe,
    dhcp::{
        DHCP_DISCOVER_LOAD_INTERVAL, DhcpDiscoverLoadProbe, DhcpReleaseProbe, DhcpRogueServerProbe,
        DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope,
    },
    dhcpv6::Dhcpv6Probe,
    discovery::{CdpAdvertiseProbe, CdpLoadProbe},
    dot1x::{Dot1xProbe, Dot1xRelayProbe, RelayDestination},
    first_hop::hsrp::HsrpActiveProbe,
    mpls::{MplsIcmpEchoProbe, MplsProbeLabels, MplsTcpSynProbe, MplsUdpProbe},
    router::RouterProbe,
    stp::{StpGuardProbe, StpTcnProbe},
    switching::dtp::DtpProbe,
    switching::vtp::{
        VtpAddVlanProbe, VtpAddVlanTransactionProbe, VtpDeleteVlanProbe, VtpEthernetVlan,
        VtpVersion,
    },
};
use l2_core::MacAddress;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::Duration,
};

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

enum FrameSchedule {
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
    kind: IntentKind,
    source_mac: MacAddress,
    limits: Limits,
    frames: FrameSchedule,
}

impl Intent {
    fn single(
        kind: IntentKind,
        source_mac: MacAddress,
        limits: Limits,
        frame: &[u8],
    ) -> io::Result<Self> {
        Self::repeated(kind, source_mac, limits, frame, 1)
    }

    fn repeated(
        kind: IntentKind,
        source_mac: MacAddress,
        limits: Limits,
        frame: &[u8],
        count: u8,
    ) -> io::Result<Self> {
        Ok(Self {
            kind,
            source_mac,
            limits,
            frames: FrameSchedule::Repeated {
                frame: crate::buffer::copy(frame)?,
                count,
            },
        })
    }

    fn sequence<'a>(
        kind: IntentKind,
        source_mac: MacAddress,
        limits: Limits,
        source_frames: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> io::Result<Self> {
        if source_frames.len() == 0 {
            return Err(io::Error::other("intent frame sequence is empty"));
        }
        let _count = u8::try_from(source_frames.len()).map_err(io::Error::other)?;
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(source_frames.len())
            .map_err(io::Error::other)?;
        for frame in source_frames {
            frames.push(crate::buffer::copy(frame)?);
        }
        Ok(Self {
            kind,
            source_mac,
            limits,
            frames: FrameSchedule::Sequence(frames),
        })
    }

    pub fn arp(probe: &ArpProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::Arp {
                source: probe.source_ip(),
                target: probe.target(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn dhcp(probe: &DhcpProbe) -> io::Result<Self> {
        // The allowlist is a reporting choice and does not alter transmitted bytes
        Self::single(
            IntentKind::Dhcp {
                transaction: probe.transaction(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn ndp(probe: &NdpProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::Ndp {
                source: probe.source_ip(),
                prefix_len: probe.prefix_len(),
                target: probe.target(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn dot1x(probe: &Dot1xProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::Dot1x,
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn router_solicit(probe: &RouterProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::RouterSolicit {
                source: probe.source_ip(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn dhcpv6(probe: &Dhcpv6Probe) -> io::Result<Self> {
        Self::single(
            IntentKind::Dhcpv6 {
                source: probe.source_ip(),
                transaction: probe.transaction(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn canary_tx(tx: &CanaryTx) -> io::Result<Self> {
        Self::single(
            IntentKind::CanaryTx {
                destination: tx.destination(),
                payload: *tx.payload(),
                encapsulation: tx.encapsulation(),
            },
            tx.source_mac(),
            tx.limits(),
            tx.frame(),
        )
    }

    pub const fn canary_listen(monitor: &CanaryMonitor) -> Self {
        let kind = match monitor.encapsulation() {
            CanaryEncapsulation::Untagged => ListenKind::Canary,
            CanaryEncapsulation::SingleTagged { vlan } => ListenKind::CanarySingleTagged { vlan },
            CanaryEncapsulation::DoubleTagged {
                outer_vlan,
                inner_vlan,
            } => ListenKind::CanaryDoubleTagged {
                outer_vlan,
                inner_vlan,
            },
        };
        Self::listen(monitor.receiver_mac(), monitor.limits(), kind)
    }

    pub fn dtp_probe(probe: &DtpProbe) -> io::Result<Self> {
        Self::repeated(
            IntentKind::DtpProbe {
                domain: crate::buffer::copy(probe.domain())?,
                interval_ms: u16::try_from(probe.interval().as_millis())
                    .map_err(io::Error::other)?,
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            l2_active::switching::dtp::DTP_PROBE_SENDS,
        )
    }

    pub fn stp_guard_probe(probe: &StpGuardProbe) -> io::Result<Self> {
        Self::repeated(
            IntentKind::StpGuardProbe,
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            l2_active::stp::STP_GUARD_SENDS,
        )
    }

    pub fn stp_tcn_probe(probe: &StpTcnProbe) -> io::Result<Self> {
        Self::repeated(
            IntentKind::StpTcnProbe,
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            l2_active::stp::STP_TCN_SENDS,
        )
    }

    pub fn vtp_add_vlan_probe(probe: &VtpAddVlanProbe) -> io::Result<Self> {
        Self::repeated(
            IntentKind::VtpAddVlanProbe {
                domain: crate::buffer::copy(probe.domain())?,
                revision: probe.revision(),
                vlan_id: probe.vlan_id(),
                vlan_name: crate::buffer::copy(probe.vlan_name())?,
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            l2_active::switching::vtp::VTP_ADD_SENDS,
        )
    }

    pub fn vtp_add_vlan_transaction(probe: &VtpAddVlanTransactionProbe) -> io::Result<Self> {
        Self::sequence(
            IntentKind::VtpAddVlanTransaction {
                version: probe.version(),
                domain: crate::buffer::copy(probe.domain())?,
                learned_revision: probe.learned_revision(),
                updater: probe.updater(),
                current_vlans: probe
                    .advertised_vlans()
                    .iter()
                    .filter(|vlan| vlan.id() != probe.added_vlan().id())
                    .cloned()
                    .collect(),
                added_vlan: probe.added_vlan().clone(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frames().iter().map(AsRef::as_ref),
        )
    }

    pub fn vtp_delete_vlan_transaction_from_snapshot(
        probe: &VtpDeleteVlanProbe,
        snapshot: &l2_active::switching::vtp::VtpDatabaseSnapshot,
    ) -> io::Result<Self> {
        Self::sequence(
            IntentKind::VtpDeleteVlanTransaction {
                version: snapshot.version(),
                domain: crate::buffer::copy(snapshot.domain())?,
                learned_revision: snapshot.revision(),
                updater: probe.updater(),
                current_vlans: snapshot.vlans().to_vec(),
                mode: probe.mode(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frames().iter().map(AsRef::as_ref),
        )
    }

    pub fn cdp_advertise_probe(probe: &CdpAdvertiseProbe) -> io::Result<Self> {
        Self::repeated(
            IntentKind::CdpAdvertiseProbe {
                device: crate::buffer::copy(probe.device())?,
                port: crate::buffer::copy(probe.port())?,
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            l2_active::discovery::CDP_PROBE_SENDS,
        )
    }

    pub fn cdp_load_probe(probe: &CdpLoadProbe) -> io::Result<Self> {
        Self::sequence(
            IntentKind::CdpLoadProbe {
                device_prefix: crate::buffer::copy(probe.device_prefix())?,
                port: crate::buffer::copy(probe.port())?,
                identity_count: probe.identity_count(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frames().iter().map(AsRef::as_ref),
        )
    }

    pub fn hsrp_active_probe(probe: &HsrpActiveProbe) -> io::Result<Self> {
        Self::sequence(
            IntentKind::HsrpActiveProbe {
                source: probe.source_ip(),
                virtual_ip: probe.virtual_ip(),
                group: probe.group(),
                authentication: probe.authentication(),
            },
            probe.source_mac(),
            probe.limits(),
            probe
                .frames()
                .iter()
                .map(<[u8; l2_active::first_hop::hsrp::HSRP_ACTIVE_FRAME_LEN]>::as_slice),
        )
    }

    pub fn dhcp_release(probe: &DhcpReleaseProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::DhcpRelease {
                client_ip: probe.client_ip(),
                server_mac: probe.server_mac(),
                server_ip: probe.server_ip(),
                transaction: probe.transaction(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn dhcp_discover_load(
        probe: &DhcpDiscoverLoadProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let mut clients = Vec::new();
        clients
            .try_reserve_exact(probe.clients().len())
            .map_err(io::Error::other)?;
        clients.extend(
            probe
                .clients()
                .iter()
                .map(|client| client.source_mac().bytes()),
        );
        Self::sequence(
            IntentKind::DhcpDiscoverLoad {
                transaction_seed: probe.transaction_seed(),
                identity_count: probe.identity_count(),
                clients,
                acknowledgement,
            },
            probe.source_mac(),
            probe.limits(),
            probe.frames().iter().map(AsRef::as_ref),
        )
    }

    pub fn dhcp_rogue_server(
        probe: &DhcpRogueServerProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let terminal = match probe.final_response() {
            DhcpServerFinalResponse::Ack => probe.ack_frame(),
            DhcpServerFinalResponse::Nak => probe.nak_frame(),
        };
        Self::sequence(
            IntentKind::DhcpRogueServer {
                scope: probe.scope(),
                lease: probe.lease().clone(),
                final_response: probe.final_response(),
                acknowledgement,
            },
            probe.scope().server_mac(),
            probe.limits(),
            [probe.offer_frame(), terminal].into_iter(),
        )
    }

    pub fn mpls_udp_probe(probe: &MplsUdpProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::MplsUdpProbe {
                scope: MplsScope {
                    destination_mac: probe.destination_mac(),
                    labels: probe_labels(probe.labels())?,
                    source_ip: probe.source_ip(),
                    destination_ip: probe.destination_ip(),
                },
                source_port: probe.source_port(),
                destination_port: probe.destination_port(),
                canary_identity: probe.canary_identity(),
                payload: *probe.payload(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn mpls_tcp_syn_probe(probe: &MplsTcpSynProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::MplsTcpSynProbe {
                scope: MplsScope {
                    destination_mac: probe.destination_mac(),
                    labels: probe_labels(probe.labels())?,
                    source_ip: probe.source_ip(),
                    destination_ip: probe.destination_ip(),
                },
                source_port: probe.source_port(),
                destination_port: probe.destination_port(),
                sequence: probe.sequence(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn mpls_icmp_echo_probe(probe: &MplsIcmpEchoProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::MplsIcmpEchoProbe {
                scope: MplsScope {
                    destination_mac: probe.destination_mac(),
                    labels: probe_labels(probe.labels())?,
                    source_ip: probe.source_ip(),
                    destination_ip: probe.destination_ip(),
                },
                identifier: probe.identifier(),
                sequence: probe.sequence(),
            },
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    /// Build a relay intent whose admitted interface identity may differ from
    /// the typed transparent peer identity encoded into the Ethernet frame
    pub fn dot1x_relay_on(
        probe: &Dot1xRelayProbe,
        interface_source: MacAddress,
    ) -> io::Result<Self> {
        let relay = probe.relay();
        Self::single(
            IntentKind::Dot1xRelay {
                ingress_source: relay.ingress_source(),
                destination: relay.destination(),
                version: relay.version(),
                eap: crate::buffer::copy(relay.eap())?,
                transparent: relay.is_transparent(),
            },
            interface_source,
            probe.limits(),
            probe.frame(),
        )
    }

    pub const fn listen(source_mac: MacAddress, limits: Limits, kind: ListenKind) -> Self {
        Self {
            kind: IntentKind::Listen(kind),
            source_mac,
            limits,
            frames: FrameSchedule::Listen,
        }
    }

    const fn extended_listen(
        kind: ExtendedIntentKind,
        source_mac: MacAddress,
        limits: Limits,
    ) -> Self {
        Self {
            kind: IntentKind::Extended(kind),
            source_mac,
            limits,
            frames: FrameSchedule::Listen,
        }
    }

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

fn probe_labels(labels: &[u32]) -> io::Result<MplsProbeLabels> {
    match labels {
        [single] => Ok(MplsProbeLabels::Single(*single)),
        [outer, inner] => Ok(MplsProbeLabels::Double {
            outer: *outer,
            inner: *inner,
        }),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MPLS probe requires one or two labels",
        )),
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
