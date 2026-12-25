//! IPv6, ARP, `QinQ`, VXLAN, ISL, and STP extended `Intent` builders

use std::io;

use l2_active::{
    NeighborOverrideAssessment,
    dhcpv6::Dhcpv6ShieldAssessment,
    dot1q::{ProviderQinQMonitor, ProviderQinQProbe, TaggedArpAssessment},
    isl::IslCanaryProbe,
    router::RaGuardAssessment,
    stp::{MstpProbe, PvstProbe, StpAlternateProbe, StpLoadProbe},
    vxlan::VxlanProbe,
};

use crate::intent::{ActiveAssessmentAcknowledgement, Intent, IntentKind};

use super::super::ExtendedIntentKind;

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
}
