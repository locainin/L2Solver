//! Consolidated single-binary integration test suite for `l2-active`

pub mod support {
    include!("support/link.rs");
    include!("support/helpers.rs");
}

#[path = "support/listen_invariants.rs"]
mod listen_invariants;
#[path = "support/probe_invariants.rs"]
mod probe_invariants;
#[path = "support/receive_only_veth.rs"]
mod receive_only_veth;
#[path = "support/sensitive_error.rs"]
mod sensitive_error;

#[path = "arp"]
mod arp {
    mod fixture;
    mod plan;
    mod session;
}

#[path = "dhcp"]
mod dhcp {
    mod fixture;
    mod load;
    mod namespace;
    mod plan;
    mod release;
    mod server;
    mod session;
}

#[path = "discovery"]
mod discovery {
    mod dcbx;
    mod fixture;
    mod independent;
    mod lldp_med;
    mod probe;
    mod session;
}

#[path = "dot1x"]
mod dot1x {
    mod fixture;
    mod key;
    mod namespace;
    mod plan;
    mod relay;
    mod session;
}

#[path = "first_hop/hsrp"]
mod first_hop_hsrp {
    mod fixture;
    mod probe;
    mod session;
}

#[path = "first_hop/vrrp"]
mod first_hop_vrrp {
    mod fixture;
    mod probe;
    mod session;
}

#[path = "isl"]
mod isl {
    mod bounds;
    mod fixture;
    mod probe;
    mod session;
}

#[path = "mpls"]
mod mpls {
    mod fixture;
    mod probe;
    mod session;
}

#[path = "ndp"]
mod ndp {
    mod fixture;
    #[cfg(target_os = "linux")]
    mod namespace;
    mod plan;
    mod session;
}

#[path = "stp"]
mod stp {
    mod extended;
    mod fixture;
    mod independent;
    mod monitor;
    mod probe;
}

#[path = "switching"]
mod switching {
    mod dtp;
    mod fixture;
    mod session;
    mod truncation;
    mod vtp;
    mod vtp_probe;
}

#[path = "suites/canary.rs"]
mod canary;
#[path = "suites/dot1q.rs"]
mod dot1q;
#[path = "suites/first_hop_glbp.rs"]
mod first_hop_glbp;
#[path = "suites/ipv6_guard_assessments.rs"]
mod ipv6_guard_assessments;
#[path = "suites/lacp.rs"]
mod lacp;
#[path = "suites/mka.rs"]
mod mka;
#[path = "suites/pagp.rs"]
mod pagp;
#[path = "suites/pppoe.rs"]
mod pppoe;
#[path = "suites/regressions/mod.rs"]
mod regressions;
#[path = "suites/router_dhcpv6.rs"]
mod router_dhcpv6;
#[path = "suites/udld.rs"]
mod udld;
#[path = "suites/vxlan/mod.rs"]
mod vxlan;
