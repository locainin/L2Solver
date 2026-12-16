//! Operator-facing commands for native Layer-2 assessments

#![forbid(unsafe_code)]

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/cli/fixture_assert.rs"]
mod fixture_assert;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/cli/mock_link.rs"]
mod mock_link;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/first_hop/mod.rs"]
mod first_hop_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/mpls/mod.rs"]
mod mpls_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/mka/output.rs"]
mod mka_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/pppoe/output.rs"]
mod pppoe_tests;

#[cfg(test)]
#[path = "../tests/observer_arguments/mod.rs"]
mod observer_argument_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/observer_session/mod.rs"]
mod observer_session_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../l2-active/tests/support/mod.rs"]
mod test_support;

mod arguments;
#[cfg(target_os = "linux")]
mod arp_lab;
#[cfg(target_os = "linux")]
mod arp_lab_output;
#[cfg(target_os = "linux")]
mod arp_output;
#[cfg(target_os = "linux")]
mod canary_assess;
#[cfg(target_os = "linux")]
mod canary_output;
mod capabilities;
mod cdp_probe;
mod coverage;
mod dhcp_active;
#[cfg(target_os = "linux")]
mod dhcp_output;
mod dhcp_probe;
mod dhcp_release;
#[cfg(target_os = "linux")]
mod dhcpv6_output;
mod dhcpv6_probe;
mod discovery_extended_probe;
#[cfg(target_os = "linux")]
mod dot1x_output;
mod dot1x_probe;
mod dot1x_relay;
mod dtp_probe;
mod eapol_key_relay;
mod error;
mod ethernet_view;
mod execution;
#[cfg(target_os = "linux")]
mod first_hop_extended_output;
mod first_hop_extended_probe;
#[cfg(target_os = "linux")]
mod first_hop_output;
mod first_hop_probe;
mod hsrp_probe;
mod interface_capabilities;
mod interface_view;
mod isl_probe;
#[cfg(target_os = "linux")]
mod link_control_output;
mod link_control_probe;
#[cfg(target_os = "linux")]
mod listen_output;
mod listen_probe;
#[cfg(target_os = "linux")]
mod mka_output;
mod mka_probe;
#[cfg(target_os = "linux")]
mod mpls_output;
mod mpls_probe;
#[cfg(target_os = "linux")]
mod ndp_output;
mod ndp_probe;
mod observer_arguments;
#[cfg(target_os = "linux")]
mod observer_session;
#[cfg(target_os = "linux")]
mod pppoe_output;
mod pppoe_probe;
mod preflight;
mod probe;
mod provider_qinq;
#[cfg(target_os = "linux")]
mod report_common;
#[cfg(target_os = "linux")]
mod router_output;
mod router_probe;
mod runner;
#[cfg(target_os = "linux")]
mod safe_json;
#[cfg(target_os = "linux")]
mod session_options;
#[cfg(target_os = "linux")]
mod state_assessment_output;
mod state_assessment_probe;
#[cfg(target_os = "linux")]
mod stp_extended_output;
mod stp_probe;
mod switching_probe;
mod vlan_arguments;
mod vlan_assessment;
mod vtp_acquire;
mod vtp_probe;
#[cfg(target_os = "linux")]
mod vxlan_output;
mod vxlan_probe;

pub use arguments::{
    ActiveArgs, ActiveCommand, ArpCommand, ArpLabArgs, ArpProbeArgs, CanaryAssessArgs,
    CanaryCommand, CanaryExpectation, CdpAdvertiseArgs, CdpLoadArgs, CdpRefreshArgs, Cli, DcbxArgs,
    DhcpCommand, DhcpDiscoverLoadArgs, DhcpProbeArgs, DhcpReleaseArgs, DhcpRogueServerArgs,
    DhcpServerResponse, Dhcpv6Duid, Dhcpv6ProbeArgs, Dhcpv6ShieldArgs, Dhcpv6ShieldMessage,
    DiscoveryCommand, Dot1xCommand, Dot1xProbeArgs, Dot1xRelayArgs, DtpCommand, DtpNegotiateArgs,
    EapolKeyRelayArgs, InterfaceArgs, IslCanaryArgs, IslCommand, LacpArgs, LinkControlCommand,
    ListenArgs, ListenCommand, LldpMedArgs, MstpArgs, NdpCommand, NdpProbeArgs,
    NeighborOverrideArgs, OutputFormat, PagpArgs, PppoeCommand, PppoeDiscoverArgs, PvstArgs,
    RaGuardArgs, RouterProbeArgs, SessionArgs, StpAlternateArgs, StpCommand, StpGuardArgs,
    StpLoadArgs, StpLoadMode, StpTcnArgs, TaggedArpArgs, UdldArgs, VtpAcquireArgs, VtpAddVlanArgs,
    VtpCommand, VtpDeleteAllVlansArgs, VtpDeleteVlanArgs, VxlanAssessArgs, VxlanCommand,
    VxlanMobilitySource,
};
#[doc(hidden)]
pub use coverage::{EXTENDED_CLI_CAPABILITIES, cli_subcommand_paths};
pub use error::{Error, write_error};
pub use execution::{ActiveOutcome, execute, execute_process};
pub use l2_io::BrokenPipeWriter;
pub use observer_arguments::{
    GlbpAdvertiseArgs, GlbpCommand, GlbpObserveArgs, GlbpStateArg, HsrpAdvertiseArgs,
    HsrpClaimActiveArgs, HsrpCommand, HsrpObserveArgs, HsrpOpcodeArg, HsrpStateArg, MplsCommand,
    MplsIcmpEchoProbeArgs, MplsObserveArgs, MplsProbeArgs, MplsTcpSynProbeArgs, ObserveArgs,
    ObserveCommand, VrrpAdvertiseArgs, VrrpCommand, VrrpObserveArgs,
};
pub use vlan_arguments::{
    ProviderQinQArgs, QinQCellArgs, QinQExpectedTransformation, QinQTagArgs, VlanAssessmentArgs,
    VlanCommand,
};

pub(crate) const fn hex_digit(nibble: u8) -> u8 {
    let masked = nibble & 0x0f;
    if masked < 10 {
        b'0' + masked
    } else {
        b'a' + (masked - 10)
    }
}

/// Zero-allocation stack formatter and JSON serializer for six-byte MAC addresses
#[derive(Clone, Copy)]
pub(crate) struct MacText(pub [u8; 6]);

impl MacText {
    const fn to_ascii(self) -> [u8; 17] {
        let [b0, b1, b2, b3, b4, b5] = self.0;
        [
            hex_digit(b0 >> 4),
            hex_digit(b0),
            b':',
            hex_digit(b1 >> 4),
            hex_digit(b1),
            b':',
            hex_digit(b2 >> 4),
            hex_digit(b2),
            b':',
            hex_digit(b3 >> 4),
            hex_digit(b3),
            b':',
            hex_digit(b4 >> 4),
            hex_digit(b4),
            b':',
            hex_digit(b5 >> 4),
            hex_digit(b5),
        ]
    }
}

impl std::fmt::Display for MacText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bytes = self.to_ascii();
        let text = std::str::from_utf8(&bytes).map_err(|_| std::fmt::Error)?;
        formatter.write_str(text)
    }
}

impl serde::Serialize for MacText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.to_ascii();
        let text = std::str::from_utf8(&bytes).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(text)
    }
}

pub(crate) fn format_mac(bytes: [u8; 6]) -> String {
    let ascii = MacText(bytes).to_ascii();
    String::from_utf8(ascii.to_vec()).unwrap_or_default()
}
