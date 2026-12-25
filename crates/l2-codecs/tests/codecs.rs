//! Consolidated integration test suite for `l2-codecs`

#[path = "../../../tests/fixtures/cdp.rs"]
mod cdp_fixture;
mod lldp_fixture;

#[path = "suite/bidirectional.rs"]
mod bidirectional;
#[path = "suite/cdp.rs"]
mod cdp;
#[path = "suite/checksum.rs"]
mod checksum;
#[path = "suite/dns.rs"]
mod dns;
#[path = "suite/encode.rs"]
mod encode;
#[path = "suite/evpn.rs"]
mod evpn;
#[path = "suite/first_hop.rs"]
mod first_hop;
#[path = "suite/lldp.rs"]
mod lldp;
#[path = "suite/model.rs"]
mod model;
#[path = "suite/passive_integrity.rs"]
mod passive_integrity;
#[path = "suite/passive_lengths.rs"]
mod passive_lengths;
#[path = "suite/review.rs"]
mod review;
#[path = "suite/review_properties.rs"]
mod review_properties;
#[path = "suite/review_wire.rs"]
mod review_wire;
#[path = "suite/stp.rs"]
mod stp;
#[path = "suite/switch_extensions.rs"]
mod switch_extensions;
