//! Consolidated namespace-fixture packet integration tests

#![cfg(target_os = "linux")]

#[path = "support/child_mode.rs"]
mod child_mode;

#[path = "support/probe_fixture.rs"]
mod probe_fixture;

#[path = "support/receive_only.rs"]
mod receive_only;

#[path = "support/switching_membership.rs"]
mod switching_membership;

#[path = "packet_namespace/dhcp.rs"]
mod dhcp;
#[path = "packet_namespace/discovery.rs"]
mod discovery;
#[path = "packet_namespace/dot1x.rs"]
mod dot1x;
#[path = "packet_namespace/hsrp.rs"]
mod hsrp;
#[path = "packet_namespace/isl.rs"]
mod isl;
#[path = "packet_namespace/isolated.rs"]
mod isolated;
#[path = "packet_namespace/mpls.rs"]
mod mpls;
#[path = "packet_namespace/ndp.rs"]
mod ndp;
#[path = "packet_namespace/ndp_global.rs"]
mod ndp_global;
#[path = "packet_namespace/stp.rs"]
mod stp;
#[path = "packet_namespace/switching.rs"]
mod switching;
#[path = "vlan/packet.rs"]
mod vlan;
#[path = "packet_namespace/vrrp.rs"]
mod vrrp;

// Keep the three child entry points referenced by shared Python fixtures at the crate root
#[test]
fn owned_veth_carries_one_real_arp_probe_and_confirms_cleanup()
-> Result<(), Box<dyn std::error::Error>> {
    isolated::run_arp_probe()
}

#[test]
fn ieee8021q_arp_uses_the_configured_vlan_and_filters_wrong_vid()
-> Result<(), Box<dyn std::error::Error>> {
    vlan::run_ieee8021q_arp()
}

#[test]
fn reorder_off_is_rejected_before_any_transmission() -> Result<(), Box<dyn std::error::Error>> {
    vlan::run_reorder_off()
}
