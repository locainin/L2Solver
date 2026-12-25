//! Sealed extended-plan trait bridging core probes to the active helper

use std::{io, path::Path, sync::atomic::AtomicBool, time::Instant};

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
use l2_core::MacAddress;

use crate::{
    InterfaceInfo, InterfaceSelector,
    intent::{ActiveAssessmentAcknowledgement, Intent},
};

use super::link::HelperLink;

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
    (consented $plan:ty, $label:literal, |$self:ident, $mac:ident, $ack:ident| $intent:expr) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &$self,
                executable: &Path,
                selector: &InterfaceSelector,
                expected: &InterfaceInfo,
                acknowledgement: Option<ActiveAssessmentAcknowledgement>,
                requested_deadline: Instant,
                cancelled: &AtomicBool,
            ) -> io::Result<HelperLink> {
                let $ack = acknowledgement.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        concat!($label, " requires active-assessment acknowledgement"),
                    )
                })?;
                let $mac = expected;
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    $intent,
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
    (unconsented $plan:ty, $message:literal, |$self:ident, $mac:ident| $intent:expr) => {
        impl extended_plan_sealed::Sealed for $plan {}
        impl ExtendedPlan for $plan {
            fn open_helper(
                &$self,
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
                let $mac = expected;
                HelperLink::open_operation(
                    executable,
                    selector,
                    expected,
                    $intent,
                    requested_deadline,
                    cancelled,
                )
            }
        }
    };
    (consented $plan:ty, $intent:ident, $label:literal) => {
        extended_plan!(consented $plan, $label, |self, _expected, ack| Intent::$intent(self, ack));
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
extended_plan!(consented HsrpAdvertisementProbe, "HSRP advertisement assessment", |self, expected, ack| {
    Intent::hsrp_advertisement(self, MacAddress::new(expected.mac()).map_err(io::Error::other)?, ack)
});
extended_plan!(consented VrrpV3Probe, "VRRPv3 assessment", |self, expected, ack| {
    Intent::vrrp_v3(self, MacAddress::new(expected.mac()).map_err(io::Error::other)?, ack)
});
extended_plan!(consented EapolKeyRelayProbe, "EAPOL-Key relay", |self, expected, ack| {
    Intent::eapol_key_relay(MacAddress::new(expected.mac()).map_err(io::Error::other)?, self, ack)
});
extended_plan!(unconsented PppoeDiscoveryProbe, "PPPoE discovery does not accept disruptive-operation acknowledgement", |self, _expected| {
    Intent::pppoe_discovery(self)
});
extended_plan!(unconsented ProviderQinQMonitor, "provider-QinQ monitoring does not accept disruptive-operation acknowledgement", |self, _expected| {
    Ok(Intent::provider_qinq_monitor(self))
});
extended_plan!(unconsented GlbpMonitor, "GLBP monitoring does not accept disruptive-operation acknowledgement", |self, expected| {
    Ok(Intent::glbp_monitor(MacAddress::new(expected.mac()).map_err(io::Error::other)?, self))
});
extended_plan!(unconsented EapolKeyMonitor, "EAPOL-Key monitoring does not accept active-assessment acknowledgement", |self, expected| {
    Ok(Intent::eapol_key_monitor(MacAddress::new(expected.mac()).map_err(io::Error::other)?, self))
});
