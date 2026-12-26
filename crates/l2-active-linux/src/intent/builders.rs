//! Typed `Intent` constructors for core protocols

use std::io;

use l2_active::{
    ArpProbe, Limits, NdpProbe,
    canary::{CanaryEncapsulation, CanaryMonitor, CanaryTx},
    dhcp::{
        DhcpDiscoverLoadProbe, DhcpProbe, DhcpReleaseProbe, DhcpRogueServerProbe,
        DhcpServerFinalResponse,
    },
    dhcpv6::Dhcpv6Probe,
    discovery::{CdpAdvertiseProbe, CdpLoadProbe},
    dot1x::{Dot1xProbe, Dot1xRelayProbe},
    first_hop::hsrp::HsrpActiveProbe,
    mpls::{MplsIcmpEchoProbe, MplsProbeLabels, MplsTcpSynProbe, MplsUdpProbe},
    router::RouterProbe,
    stp::{StpGuardProbe, StpTcnProbe},
    switching::{
        dtp::DtpProbe,
        vtp::{VtpAddVlanProbe, VtpAddVlanTransactionProbe, VtpDeleteVlanProbe},
    },
};
use l2_core::MacAddress;

use super::{
    extended::ExtendedIntentKind,
    types::{
        ActiveAssessmentAcknowledgement, FrameSchedule, Intent, IntentKind, ListenKind, MplsScope,
    },
};

impl Intent {
    pub(super) fn single(
        kind: IntentKind,
        source_mac: MacAddress,
        limits: Limits,
        frame: &[u8],
    ) -> io::Result<Self> {
        Self::repeated(kind, source_mac, limits, frame, 1)
    }

    pub(super) fn repeated(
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

    pub(super) fn sequence<'a>(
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

    pub(super) const fn extended_listen(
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
