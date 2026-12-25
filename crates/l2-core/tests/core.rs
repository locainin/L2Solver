// Consolidated integration test binary for l2-core
const DESTINATION: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00];
const SOURCE: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

#[path = "core/encode.rs"]
mod encode;
#[path = "core/ethernet.rs"]
mod ethernet;
#[path = "core/helpers.rs"]
mod helpers;
#[path = "core/mac.rs"]
mod mac;
#[path = "core/vlan.rs"]
mod vlan;
