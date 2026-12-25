//! Typed arguments shared by the standalone and main application commands

mod arp_ndp;
mod dhcp;
mod discovery;
mod encapsulation;
mod link;
mod parsers;
mod root;
mod switching;

pub use self::{
    arp_ndp::{
        ArpCommand, ArpProbeArgs, NdpCommand, NdpProbeArgs, NeighborOverrideArgs, RaGuardArgs,
        RouterProbeArgs, TaggedArpArgs,
    },
    dhcp::{
        DhcpCommand, DhcpDiscoverLoadArgs, DhcpProbeArgs, DhcpReleaseArgs, DhcpRogueServerArgs,
        DhcpServerResponse, Dhcpv6Duid, Dhcpv6ProbeArgs, Dhcpv6ShieldArgs, Dhcpv6ShieldMessage,
    },
    discovery::{
        CdpAdvertiseArgs, CdpLoadArgs, CdpRefreshArgs, DcbxArgs, DiscoveryCommand, LldpMedArgs,
    },
    encapsulation::{
        IslCanaryArgs, IslCommand, VxlanAssessArgs, VxlanCommand, VxlanMobilitySource,
    },
    link::{
        Dot1xCommand, Dot1xProbeArgs, Dot1xRelayArgs, EapolKeyRelayArgs, LacpArgs,
        LinkControlCommand, PagpArgs, PppoeCommand, PppoeDiscoverArgs, UdldArgs,
    },
    parsers::{interface_selector, ipv4_address, mac_address, nonzero_u8_range, nonzero_u16_range},
    root::{
        ActiveArgs, ActiveCommand, CanaryAssessArgs, CanaryCommand, CanaryExpectation, Cli,
        InterfaceArgs, InterfaceSessionArgs, ListenArgs, OutputFormat, SessionArgs,
    },
    switching::{
        DtpCommand, DtpNegotiateArgs, MstpArgs, PvstArgs, StpAlternateArgs, StpCommand,
        StpGuardArgs, StpLoadArgs, StpLoadMode, StpTcnArgs, VtpAcquireArgs, VtpAddVlanArgs,
        VtpCommand, VtpDeleteAllVlansArgs, VtpDeleteVlanArgs, VtpTransactionArgs,
    },
};
