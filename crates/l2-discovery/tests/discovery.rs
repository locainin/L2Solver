//! Consolidated integration test suite for `l2-discovery`

use l2_core::{EthernetFrame, FrameField};

#[path = "../../../tests/fixtures/cdp.rs"]
mod cdp_fixture;

const TEST_SOURCE: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

const fn eth_field(field: FrameField, payload: &[u8]) -> EthernetFrame<'_> {
    EthernetFrame {
        destination: [0xff; 6],
        source: TEST_SOURCE,
        vlan_tags: l2_core::VlanTags::new(),
        payload,
        padding: &[],
        field,
    }
}

const fn eth(ether_type: u16, payload: &[u8]) -> EthernetFrame<'_> {
    eth_field(FrameField::EtherType(ether_type), payload)
}

#[path = "suite/cdp.rs"]
mod cdp;
#[path = "suite/dns.rs"]
mod dns;
#[path = "suite/fingerprint.rs"]
mod fingerprint;
#[path = "suite/fragments.rs"]
mod fragments;
#[path = "suite/identity.rs"]
mod identity;
#[path = "suite/ip.rs"]
mod ip;
#[path = "suite/link.rs"]
mod link;
#[path = "suite/model.rs"]
mod model;
#[path = "suite/passive_broadcast.rs"]
mod passive_broadcast;
#[path = "suite/protocol_regressions.rs"]
mod protocol_regressions;
