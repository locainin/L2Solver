use std::{
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16},
    time::Duration,
};

use l2_active::{
    CapabilityId,
    dhcpv6::Dhcpv6ServerMessage,
    discovery::{DcbxApplication, DcbxEts, DcbxPfc, LldpMedApplication},
    dot1q::QinQStack,
    dot1x::EapolKeyRelayDirection,
    first_hop::{
        glbp::GlbpGatewayState,
        hsrp::{HsrpOpcode, HsrpState},
    },
    lacp::LacpParticipant,
    pagp::{PagpFlags, PagpParticipant},
    stp::StpLoadKind,
    switching::vtp::VtpVersion,
    udld::{UdldFlags, UdldIdentity, UdldOpcode},
    vxlan::{VxlanAuthenticatedStep, VxlanEndpoint},
};
use l2_canary::CanaryIdentity;
use l2_core::MacAddress;

use crate::intent::{ActiveAssessmentAcknowledgement, ListenKind, MembershipPlan};

/// Semantic inputs for extended operations reconstructed by the privileged worker
pub enum ExtendedIntentKind {
    /// A consent-gated Router Advertisement Guard parser assessment and withdrawal
    RaGuard {
        source_ip: Ipv6Addr,
        prefix: Ipv6Addr,
        prefix_len: u8,
        router_lifetime: Duration,
        valid_lifetime: Duration,
        preferred_lifetime: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A consent-gated transaction-correlated `DHCPv6` server response
    Dhcpv6Shield {
        message: Dhcpv6ServerMessage,
        transaction: [u8; 3],
        client_duid: Vec<u8>,
        iaid: u32,
        server_ip: Ipv6Addr,
        server_duid: Vec<u8>,
        client_mac: MacAddress,
        client_ip: Ipv6Addr,
        offered_address: Ipv6Addr,
        preferred_lifetime: Duration,
        valid_lifetime: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A consent-gated NDP override followed by legitimate-owner restoration
    NeighborOverride {
        observer_mac: MacAddress,
        observer_ip: Ipv6Addr,
        prefix_len: u8,
        target_ip: Ipv6Addr,
        legitimate_owner_mac: MacAddress,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A consent-gated tagged ARP claim followed by mandatory restoration
    TaggedArp {
        legitimate_owner_mac: MacAddress,
        target_mac: MacAddress,
        claimed_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
        vlan: u16,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One consent-gated authenticated provider-QinQ matrix-cell transmission
    ProviderQinQProbe {
        destination: [u8; 6],
        stack: QinQStack,
        canary_identity: CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One bounded authenticated provider-QinQ transformation monitor
    ProviderQinQMonitor {
        stack: QinQStack,
        canary_identity: CanaryIdentity,
        sequence: u64,
        nonce: [u8; l2_canary::NONCE_LEN],
    },
    /// A consent-gated authenticated VXLAN injection or finite MAC-mobility sequence
    Vxlan {
        destination: VxlanEndpoint,
        vni: u32,
        inner_source: MacAddress,
        inner_destination: MacAddress,
        steps: Vec<VxlanAuthenticatedStep>,
        interval: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One consent-gated Cisco ISL envelope carrying an authenticated canary
    IslCanary {
        destination_mac: MacAddress,
        vlan_id: u16,
        priority: u8,
        port_index: NonZeroU16,
        canary_identity: CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A consent-gated finite sequence of distinct STP bridge identities
    StpLoad {
        kind: StpLoadKind,
        identity_count: u8,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// Three consent-gated RSTP alternate-role advertisements
    StpAlternate {
        root_mac: MacAddress,
        root_path_cost: u32,
        port_number: u16,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated MSTP CIST advertisement
    Mstp {
        external_root: MacAddress,
        regional_root: MacAddress,
        region_name: Vec<u8>,
        revision: u16,
        digest: [u8; 16],
        external_root_cost: u32,
        internal_root_cost: u32,
        port_number: u16,
        remaining_hops: u8,
        sends: u8,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One consent-gated PVST+ advertisement per selected VLAN
    Pvst {
        root_mac: MacAddress,
        vlans: Vec<u16>,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated CDP lifecycle refresh
    CdpRefresh {
        version: u8,
        hold_seconds: u8,
        device: Vec<u8>,
        port: Vec<u8>,
        capabilities: u32,
        address: Option<std::net::Ipv4Addr>,
        software: Option<Vec<u8>>,
        platform: Option<Vec<u8>>,
        send_count: u8,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated LLDP-MED network-policy refresh
    LldpMed {
        port_id: Vec<u8>,
        ttl_seconds: u16,
        application: LldpMedApplication,
        tagged: bool,
        vlan: u16,
        priority: u8,
        dscp: u8,
        send_count: u8,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated DCBX posture advertisement
    Dcbx {
        port_id: Vec<u8>,
        ttl_seconds: u16,
        ets: DcbxEts,
        pfc: DcbxPfc,
        applications: Vec<DcbxApplication>,
        send_count: u8,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated `HSRPv1` control advertisement sequence
    HsrpAdvertisement {
        use_virtual_mac: bool,
        source_ip: Ipv4Addr,
        virtual_ip: Ipv4Addr,
        group: u8,
        hello_seconds: u8,
        hold_seconds: u8,
        priority: u8,
        opcode: HsrpOpcode,
        state: HsrpState,
        authentication: [u8; 8],
        repetitions: u8,
        interval: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated `VRRPv3` advertisement sequence
    VrrpV3 {
        family: VrrpFamily,
        vrid: u8,
        priority: u8,
        interval_centiseconds: u16,
        repetitions: u8,
        send_interval: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One bounded receive-only GLBP observation window
    GlbpMonitor { group: Option<u16> },
    /// A finite consent-gated unauthenticated GLBP Hello sequence
    GlbpProbe {
        source_ip: Ipv4Addr,
        group: u16,
        virtual_ip: Ipv4Addr,
        state: GlbpGatewayState,
        priority: u8,
        hello_millis: u32,
        hold_millis: u32,
        redirect_seconds: u16,
        forwarder_timeout_seconds: u16,
        repetitions: u8,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated IEEE LACP negotiation stimulus
    Lacp {
        actor: LacpParticipant,
        partner: LacpParticipant,
        collector_max_delay: u16,
        repetitions: u8,
        interval: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated Cisco `PAgP` information sequence
    Pagp {
        flags: PagpFlags,
        local: PagpParticipant,
        partner: Option<PagpParticipant>,
        partner_count: u16,
        repetitions: u8,
        interval: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// A finite consent-gated Cisco UDLD sequence
    Udld {
        opcode: UdldOpcode,
        flags: UdldFlags,
        local: UdldIdentity,
        device_name: Vec<u8>,
        echo_peer: Option<UdldIdentity>,
        message_interval: u8,
        timeout_interval: Option<u8>,
        initial_sequence: u32,
        repetitions: u8,
        interval: Duration,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One acknowledged EAPOL Start followed by MKA posture collection
    MkaPosture {
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One receive-only peer-pinned EAPOL-Key posture window
    EapolKeyMonitor {
        authenticator: MacAddress,
        supplicant: MacAddress,
        direction: EapolKeyRelayDirection,
    },
    /// One consent-gated peer-pinned EAPOL-Key relay transmission
    EapolKeyRelay {
        authenticator: MacAddress,
        supplicant: MacAddress,
        direction: EapolKeyRelayDirection,
        eapol: Vec<u8>,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
    /// One bounded `PPPoE` Active Discovery Initiation
    PppoeDiscovery {
        service_name: Vec<u8>,
        host_unique: [u8; 16],
    },
    /// One consent-gated peer-pinned VTP database advertisement request
    VtpDatabaseRequest {
        peer: MacAddress,
        version: VtpVersion,
        domain: Vec<u8>,
        revision: u32,
        start_value: u16,
        acknowledgement: ActiveAssessmentAcknowledgement,
    },
}

pub enum VrrpFamily {
    Ipv4 {
        source: Ipv4Addr,
        addresses: Vec<Ipv4Addr>,
    },
    Ipv6 {
        source: Ipv6Addr,
        addresses: Vec<Ipv6Addr>,
    },
}

impl VrrpFamily {
    pub(crate) const fn is_ipv6(&self) -> bool {
        matches!(self, Self::Ipv6 { .. })
    }
}

impl ExtendedIntentKind {
    pub(crate) const fn tag(&self) -> u8 {
        match self {
            Self::RaGuard { .. } => 38,
            Self::Dhcpv6Shield { .. } => 39,
            Self::NeighborOverride { .. } => 40,
            Self::TaggedArp { .. } => 41,
            Self::ProviderQinQProbe { .. } => 42,
            Self::ProviderQinQMonitor { .. } => 43,
            Self::Vxlan { .. } => 44,
            Self::IslCanary { .. } => 45,
            Self::StpLoad { .. } => 46,
            Self::StpAlternate { .. } => 47,
            Self::Mstp { .. } => 48,
            Self::Pvst { .. } => 49,
            Self::CdpRefresh { .. } => 50,
            Self::LldpMed { .. } => 51,
            Self::Dcbx { .. } => 52,
            Self::HsrpAdvertisement { .. } => 53,
            Self::VrrpV3 { .. } => 54,
            Self::GlbpMonitor { .. } => 55,
            Self::GlbpProbe { .. } => 56,
            Self::Lacp { .. } => 57,
            Self::Pagp { .. } => 58,
            Self::Udld { .. } => 59,
            Self::MkaPosture { .. } => 60,
            Self::EapolKeyMonitor { .. } => 61,
            Self::EapolKeyRelay { .. } => 62,
            Self::PppoeDiscovery { .. } => 63,
            Self::VtpDatabaseRequest { .. } => 64,
        }
    }

    pub(crate) const fn minimum_send_interval(&self) -> Duration {
        match self {
            Self::RaGuard { .. } => l2_active::router::RA_GUARD_INTERVAL,
            Self::Dhcpv6Shield { .. }
            | Self::ProviderQinQProbe { .. }
            | Self::ProviderQinQMonitor { .. }
            | Self::IslCanary { .. }
            | Self::GlbpMonitor { .. }
            | Self::MkaPosture { .. }
            | Self::EapolKeyMonitor { .. }
            | Self::EapolKeyRelay { .. }
            | Self::PppoeDiscovery { .. }
            | Self::VtpDatabaseRequest { .. } => Duration::ZERO,
            Self::NeighborOverride { .. } => l2_active::NEIGHBOR_OVERRIDE_INTERVAL,
            Self::TaggedArp { .. } => l2_active::dot1q::TAGGED_ARP_INTERVAL,
            Self::StpLoad { .. } => l2_active::stp::STP_LOAD_INTERVAL,
            Self::StpAlternate { .. } => l2_active::stp::STP_ALTERNATE_INTERVAL,
            Self::Mstp { .. } | Self::Pvst { .. } => l2_active::stp::EXTENDED_STP_INTERVAL,
            Self::CdpRefresh { hold_seconds, .. } => {
                let seconds = *hold_seconds / 3;
                Duration::from_secs(if seconds < 5 { 5 } else { seconds as u64 })
            }
            Self::LldpMed { ttl_seconds, .. } | Self::Dcbx { ttl_seconds, .. } => {
                let seconds = *ttl_seconds / 4;
                Duration::from_secs(if seconds < 1 { 1 } else { seconds as u64 })
            }
            Self::Vxlan { interval, .. }
            | Self::HsrpAdvertisement { interval, .. }
            | Self::Lacp { interval, .. }
            | Self::Pagp { interval, .. }
            | Self::Udld { interval, .. } => *interval,
            Self::VrrpV3 { send_interval, .. } => *send_interval,
            Self::GlbpProbe { hello_millis, .. } => Duration::from_millis(*hello_millis as u64),
        }
    }

    pub(crate) const fn membership(&self) -> MembershipPlan {
        match self {
            Self::RaGuard { .. }
            | Self::Dhcpv6Shield { .. }
            | Self::NeighborOverride { .. }
            | Self::TaggedArp { .. }
            | Self::ProviderQinQProbe { .. }
            | Self::ProviderQinQMonitor { .. }
            | Self::PppoeDiscovery { .. } => MembershipPlan::None,
            Self::Vxlan { .. } => MembershipPlan::Unicast,
            Self::IslCanary { .. } => MembershipPlan::Listen(ListenKind::Isl),
            Self::StpLoad { .. } | Self::StpAlternate { .. } | Self::Mstp { .. } => {
                MembershipPlan::Listen(ListenKind::Stp)
            }
            Self::Pvst { .. } => MembershipPlan::Pvst,
            Self::CdpRefresh { .. } | Self::LldpMed { .. } | Self::Dcbx { .. } => {
                MembershipPlan::Listen(ListenKind::Discovery)
            }
            Self::HsrpAdvertisement { group, .. } => MembershipPlan::Listen(ListenKind::Hsrp {
                group: Some(*group),
            }),
            Self::VrrpV3 { family, vrid, .. } => match family {
                VrrpFamily::Ipv4 { .. } => MembershipPlan::Listen(ListenKind::Vrrp {
                    vrid: NonZeroU8::new(*vrid),
                }),
                VrrpFamily::Ipv6 { .. } => MembershipPlan::VrrpV6,
            },
            Self::GlbpMonitor { .. } | Self::GlbpProbe { .. } => MembershipPlan::Glbp,
            Self::Lacp { .. } => MembershipPlan::Lacp,
            Self::Pagp { .. } | Self::Udld { .. } => MembershipPlan::Cisco,
            Self::MkaPosture { .. } => MembershipPlan::Pae,
            Self::EapolKeyMonitor {
                authenticator,
                supplicant,
                direction,
            } => MembershipPlan::PaeAndUnicast(match direction {
                EapolKeyRelayDirection::AuthenticatorToSupplicant => supplicant.bytes(),
                EapolKeyRelayDirection::SupplicantToAuthenticator => authenticator.bytes(),
            }),
            Self::EapolKeyRelay {
                authenticator,
                supplicant,
                direction,
                ..
            } => MembershipPlan::PaeAndUnicast(match direction {
                EapolKeyRelayDirection::AuthenticatorToSupplicant => authenticator.bytes(),
                EapolKeyRelayDirection::SupplicantToAuthenticator => supplicant.bytes(),
            }),
            Self::VtpDatabaseRequest { .. } => MembershipPlan::Listen(ListenKind::Vtp),
        }
    }
}

/// Return the closed helper wire tags implementing one extended capability
#[must_use]
pub const fn tags_for_capability(id: CapabilityId) -> &'static [u8] {
    match id {
        CapabilityId::RaGuard => &[38],
        CapabilityId::Dhcpv6Shield => &[39],
        CapabilityId::NeighborOverride => &[40],
        CapabilityId::TaggedArp => &[41],
        CapabilityId::ProviderQinq => &[42, 43],
        CapabilityId::Vxlan => &[44],
        CapabilityId::IslCanary => &[45],
        CapabilityId::StpLoad => &[46],
        CapabilityId::StpAlternate => &[47],
        CapabilityId::Mstp => &[48],
        CapabilityId::Pvst => &[49],
        CapabilityId::CdpRefresh => &[50],
        CapabilityId::LldpMed => &[51],
        CapabilityId::Dcbx => &[52],
        CapabilityId::HsrpAdvertisement => &[53],
        CapabilityId::VrrpV3 => &[54],
        CapabilityId::Glbp => &[55, 56],
        CapabilityId::Lacp => &[57],
        CapabilityId::Pagp => &[58],
        CapabilityId::Udld => &[59],
        CapabilityId::MkaPosture => &[60],
        CapabilityId::EapolKey => &[61, 62],
        CapabilityId::PppoeDiscovery => &[63],
        CapabilityId::VtpDatabaseAcquisition => &[64],
        _ => &[],
    }
}
