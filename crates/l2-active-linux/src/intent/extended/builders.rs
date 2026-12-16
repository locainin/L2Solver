use std::{io, num::NonZeroU8};

use l2_active::{
    NeighborOverrideAssessment,
    dhcpv6::Dhcpv6ShieldAssessment,
    discovery::{CdpRefreshProbe, DcbxProbe, LldpMedProbe},
    dot1q::{ProviderQinQMonitor, ProviderQinQProbe, TaggedArpAssessment},
    dot1x::{EapolKeyMonitor, EapolKeyRelayProbe},
    first_hop::{
        glbp::{GlbpMonitor, GlbpProbe},
        hsrp::HsrpAdvertisementProbe,
        vrrp::VrrpV3Probe,
    },
    isl::IslCanaryProbe,
    lacp::LacpProbe,
    mka::MkaPostureProbe,
    pagp::PagpProbe,
    pppoe::PppoeDiscoveryProbe,
    router::RaGuardAssessment,
    stp::{MstpProbe, PvstProbe, StpAlternateProbe, StpLoadProbe},
    switching::vtp::VtpDatabaseRequestProbe,
    udld::UdldProbe,
    vxlan::VxlanProbe,
};
use l2_onpath::MacAddress;

use crate::intent::{ActiveAssessmentAcknowledgement, Intent, IntentKind};

use super::{ExtendedIntentKind, VrrpFamily, wire_helpers::copy_optional};

impl Intent {
    pub fn ra_guard(
        assessment: &RaGuardAssessment,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::sequence(
            IntentKind::Extended(ExtendedIntentKind::RaGuard {
                source_ip: assessment.source_ip(),
                prefix: assessment.prefix(),
                prefix_len: assessment.prefix_len(),
                router_lifetime: assessment.router_lifetime(),
                valid_lifetime: assessment.valid_lifetime(),
                preferred_lifetime: assessment.preferred_lifetime(),
                acknowledgement,
            }),
            assessment.source_mac(),
            assessment.limits(),
            [
                assessment.standard_frame(),
                assessment.extension_header_frame(),
                assessment.withdrawal_frame(),
            ]
            .into_iter(),
        )
    }

    pub fn dhcpv6_shield(
        assessment: &Dhcpv6ShieldAssessment,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::single(
            IntentKind::Extended(ExtendedIntentKind::Dhcpv6Shield {
                message: assessment.message(),
                transaction: assessment.client().transaction(),
                client_duid: crate::buffer::copy(assessment.client().duid())?,
                iaid: assessment.client().iaid(),
                server_ip: assessment.server_ip(),
                server_duid: crate::buffer::copy(assessment.server_duid())?,
                client_mac: assessment.client_mac(),
                client_ip: assessment.client_ip(),
                offered_address: assessment.offered_address(),
                preferred_lifetime: assessment.preferred_lifetime(),
                valid_lifetime: assessment.valid_lifetime(),
                acknowledgement,
            }),
            assessment.server_mac(),
            assessment.limits(),
            assessment.frame(),
        )
    }

    pub fn neighbor_override(
        assessment: &NeighborOverrideAssessment,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::sequence(
            IntentKind::Extended(ExtendedIntentKind::NeighborOverride {
                observer_mac: assessment.observer_mac(),
                observer_ip: assessment.observer_ip(),
                prefix_len: assessment.prefix_len(),
                target_ip: assessment.target_ip(),
                legitimate_owner_mac: assessment.legitimate_owner_mac(),
                acknowledgement,
            }),
            assessment.claimant_mac(),
            assessment.limits(),
            [assessment.claim_frame(), assessment.restoration_frame()].into_iter(),
        )
    }

    pub fn tagged_arp(
        assessment: &TaggedArpAssessment,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::sequence(
            IntentKind::Extended(ExtendedIntentKind::TaggedArp {
                legitimate_owner_mac: assessment.legitimate_owner_mac(),
                target_mac: assessment.target_mac(),
                claimed_ip: assessment.claimed_ip(),
                target_ip: assessment.target_ip(),
                vlan: assessment.vlan(),
                acknowledgement,
            }),
            assessment.assessor_mac(),
            assessment.limits(),
            [
                assessment.claim_frame().as_slice(),
                assessment.restoration_frame().as_slice(),
            ]
            .into_iter(),
        )
    }

    pub fn provider_qinq_probe(
        probe: &ProviderQinQProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::single(
            IntentKind::Extended(ExtendedIntentKind::ProviderQinQProbe {
                destination: probe.destination(),
                stack: probe.stack(),
                canary_identity: probe.canary_identity(),
                payload: *probe.payload(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub const fn provider_qinq_monitor(monitor: &ProviderQinQMonitor) -> Self {
        Self::extended_listen(
            ExtendedIntentKind::ProviderQinQMonitor {
                stack: monitor.stack(),
                canary_identity: monitor.identity(),
                sequence: monitor.sequence(),
                nonce: monitor.nonce(),
            },
            monitor.receiver_mac(),
            monitor.limits(),
        )
    }

    pub fn vxlan(
        probe: &VxlanProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let source = probe.source().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "VXLAN plan has no source")
        })?;
        let authenticated = probe.authenticated_steps();
        let mut steps = Vec::new();
        steps
            .try_reserve_exact(authenticated.len())
            .map_err(io::Error::other)?;
        steps.extend(authenticated);
        Self::sequence(
            IntentKind::Extended(ExtendedIntentKind::Vxlan {
                destination: probe.destination(),
                vni: probe.vni(),
                inner_source: probe.inner_source(),
                inner_destination: probe.inner_destination(),
                steps,
                interval: probe.interval(),
                acknowledgement,
            }),
            source.mac(),
            probe.limits(),
            probe.frames().into_iter(),
        )
    }

    pub fn isl_canary(
        probe: &IslCanaryProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::single(
            IntentKind::Extended(ExtendedIntentKind::IslCanary {
                destination_mac: probe.destination_mac(),
                vlan_id: probe.vlan_id(),
                priority: probe.priority(),
                port_index: probe.port_index(),
                canary_identity: probe.canary_identity(),
                payload: *probe.payload(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn stp_load(
        probe: &StpLoadProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::sequence(
            IntentKind::Extended(ExtendedIntentKind::StpLoad {
                kind: probe.kind(),
                identity_count: probe.identity_count(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frames().iter().map(Vec::as_slice),
        )
    }

    pub fn stp_alternate(
        probe: &StpAlternateProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::StpAlternate {
                root_mac: probe.root_mac(),
                root_path_cost: probe.root_path_cost().get(),
                port_number: probe.port_number().get(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            l2_active::stp::STP_ALTERNATE_SENDS,
        )
    }

    pub fn mstp(
        probe: &MstpProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::Mstp {
                external_root: probe.external_root(),
                regional_root: probe.regional_root(),
                region_name: crate::buffer::copy(probe.region_name())?,
                revision: probe.revision(),
                digest: probe.digest(),
                external_root_cost: probe.external_root_cost(),
                internal_root_cost: probe.internal_root_cost(),
                port_number: probe.port_number().get(),
                remaining_hops: probe.remaining_hops().get(),
                sends: probe.sends().get(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            probe.sends().get(),
        )
    }

    pub fn pvst(
        probe: &PvstProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let mut vlans = Vec::new();
        vlans
            .try_reserve_exact(probe.vlans().len())
            .map_err(io::Error::other)?;
        vlans.extend_from_slice(probe.vlans());
        Self::sequence(
            IntentKind::Extended(ExtendedIntentKind::Pvst {
                root_mac: probe.root_mac(),
                vlans,
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frames().iter().map(Vec::as_slice),
        )
    }

    pub fn cdp_refresh(
        probe: &CdpRefreshProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let advertisement = probe.advertisement();
        let profile = advertisement.profile();
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::CdpRefresh {
                version: profile.version(),
                hold_seconds: profile.hold_seconds(),
                device: crate::buffer::copy(advertisement.device())?,
                port: crate::buffer::copy(advertisement.port())?,
                capabilities: profile.capabilities(),
                address: profile.address(),
                software: copy_optional(profile.software())?,
                platform: copy_optional(profile.platform())?,
                send_count: probe.send_count(),
                interval: probe.interval(),
                acknowledgement,
            }),
            advertisement.source_mac(),
            advertisement.limits(),
            probe.frame(),
            probe.send_count(),
        )
    }

    pub fn lldp_med(
        probe: &LldpMedProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let profile = probe.profile();
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::LldpMed {
                port_id: crate::buffer::copy(profile.port_id())?,
                ttl_seconds: profile.ttl_seconds(),
                application: profile.application(),
                tagged: profile.tagged(),
                vlan: profile.vlan(),
                priority: profile.priority(),
                dscp: profile.dscp(),
                send_count: probe.send_count(),
                interval: probe.interval(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            probe.send_count(),
        )
    }

    pub fn dcbx(
        probe: &DcbxProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let profile = probe.profile();
        let mut applications = Vec::new();
        applications
            .try_reserve_exact(profile.applications().len())
            .map_err(io::Error::other)?;
        applications.extend_from_slice(profile.applications());
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::Dcbx {
                port_id: crate::buffer::copy(profile.port_id())?,
                ttl_seconds: profile.ttl_seconds(),
                ets: profile.ets().clone(),
                pfc: profile.pfc(),
                applications,
                send_count: probe.send_count(),
                interval: probe.interval(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            probe.send_count(),
        )
    }

    pub fn hsrp_advertisement(
        probe: &HsrpAdvertisementProbe,
        interface_source: MacAddress,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let profile = probe.profile();
        let virtual_mac =
            MacAddress::new([0, 0, 0x0c, 0x07, 0xac, profile.group()]).map_err(io::Error::other)?;
        let use_virtual_mac = if probe.source_mac() == interface_source {
            false
        } else if probe.source_mac() == virtual_mac {
            true
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HSRP advertisement source MAC must match the selected interface or canonical HSRP virtual MAC",
            ));
        };
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::HsrpAdvertisement {
                use_virtual_mac,
                source_ip: probe.source_ip(),
                virtual_ip: profile.virtual_ip(),
                group: profile.group(),
                hello_seconds: profile.hello_seconds(),
                hold_seconds: profile.hold_seconds(),
                priority: profile.priority(),
                opcode: profile.opcode(),
                state: profile.state(),
                authentication: profile.authentication(),
                repetitions: probe.repetitions().get(),
                interval: probe.interval(),
                acknowledgement,
            }),
            interface_source,
            probe.limits(),
            probe.frame(),
            probe.repetitions().get(),
        )
    }

    pub fn vrrp_v3(
        probe: &VrrpV3Probe,
        interface_source: MacAddress,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let family = if let Some((source, slice)) = probe.ipv4_scope() {
            let mut addresses = Vec::new();
            addresses
                .try_reserve_exact(slice.len())
                .map_err(io::Error::other)?;
            addresses.extend_from_slice(slice);
            VrrpFamily::Ipv4 { source, addresses }
        } else if let Some((source, slice)) = probe.ipv6_scope() {
            let mut addresses = Vec::new();
            addresses
                .try_reserve_exact(slice.len())
                .map_err(io::Error::other)?;
            addresses.extend_from_slice(slice);
            VrrpFamily::Ipv6 { source, addresses }
        } else {
            return Err(crate::wire::invalid_record());
        };
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::VrrpV3 {
                family,
                vrid: probe.vrid().get(),
                priority: probe.priority(),
                interval_centiseconds: probe.interval_centiseconds().get(),
                repetitions: probe.repetitions().get(),
                send_interval: probe.send_interval(),
                acknowledgement,
            }),
            interface_source,
            probe.limits(),
            probe.frame(),
            probe.repetitions().get(),
        )
    }

    pub const fn glbp_monitor(source_mac: MacAddress, monitor: &GlbpMonitor) -> Self {
        Self::extended_listen(
            ExtendedIntentKind::GlbpMonitor {
                group: monitor.group(),
            },
            source_mac,
            monitor.limits(),
        )
    }

    pub fn glbp_probe(
        probe: &GlbpProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        let profile = probe.profile();
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::GlbpProbe {
                source_ip: probe.source_ip(),
                group: profile.group(),
                virtual_ip: profile.virtual_ip(),
                state: profile.state(),
                priority: profile.priority(),
                hello_millis: profile.hello_millis(),
                hold_millis: profile.hold_millis(),
                redirect_seconds: profile.redirect_seconds(),
                forwarder_timeout_seconds: profile.forwarder_timeout_seconds(),
                repetitions: probe.repetitions().get(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            probe.repetitions().get(),
        )
    }

    pub fn lacp(
        probe: &LacpProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::Lacp {
                actor: probe.actor(),
                partner: probe.partner(),
                collector_max_delay: probe.collector_max_delay(),
                repetitions: probe.repetitions().get(),
                interval: probe.interval(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            probe.repetitions().get(),
        )
    }

    pub fn pagp(
        probe: &PagpProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::repeated(
            IntentKind::Extended(ExtendedIntentKind::Pagp {
                flags: probe.flags(),
                local: probe.local(),
                partner: probe.partner(),
                partner_count: probe.partner_count(),
                repetitions: probe.repetitions().get(),
                interval: probe.interval(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
            probe.repetitions().get(),
        )
    }

    pub fn udld(
        probe: &UdldProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::sequence(
            IntentKind::Extended(ExtendedIntentKind::Udld {
                opcode: probe.opcode(),
                flags: probe.flags(),
                local: probe.local_identity().clone(),
                device_name: crate::buffer::copy(probe.device_name())?,
                echo_peer: probe.echo_peer().cloned(),
                message_interval: probe.message_interval().get(),
                timeout_interval: probe.timeout_interval().map(NonZeroU8::get),
                initial_sequence: probe.initial_sequence().get(),
                repetitions: probe.repetitions().get(),
                interval: probe.interval(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frames().iter().map(Vec::as_slice),
        )
    }

    pub fn mka_posture(
        probe: &MkaPostureProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::single(
            IntentKind::Extended(ExtendedIntentKind::MkaPosture { acknowledgement }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub const fn eapol_key_monitor(
        interface_source: MacAddress,
        monitor: &EapolKeyMonitor,
    ) -> Self {
        Self::extended_listen(
            ExtendedIntentKind::EapolKeyMonitor {
                authenticator: monitor.authenticator(),
                supplicant: monitor.supplicant(),
                direction: monitor.direction(),
            },
            interface_source,
            monitor.limits(),
        )
    }

    pub fn eapol_key_relay(
        interface_source: MacAddress,
        probe: &EapolKeyRelayProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::single(
            IntentKind::Extended(ExtendedIntentKind::EapolKeyRelay {
                authenticator: probe.authenticator(),
                supplicant: probe.supplicant(),
                direction: probe.direction(),
                eapol: crate::buffer::copy(probe.eapol())?,
                acknowledgement,
            }),
            interface_source,
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn pppoe_discovery(probe: &PppoeDiscoveryProbe) -> io::Result<Self> {
        Self::single(
            IntentKind::Extended(ExtendedIntentKind::PppoeDiscovery {
                service_name: crate::buffer::copy(probe.service_name())?,
                host_unique: probe.host_unique(),
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }

    pub fn vtp_database_request(
        probe: &VtpDatabaseRequestProbe,
        acknowledgement: ActiveAssessmentAcknowledgement,
    ) -> io::Result<Self> {
        Self::single(
            IntentKind::Extended(ExtendedIntentKind::VtpDatabaseRequest {
                peer: probe.peer(),
                version: probe.version(),
                domain: crate::buffer::copy(probe.domain())?,
                revision: probe.revision(),
                start_value: probe.start_value(),
                acknowledgement,
            }),
            probe.source_mac(),
            probe.limits(),
            probe.frame(),
        )
    }
}
