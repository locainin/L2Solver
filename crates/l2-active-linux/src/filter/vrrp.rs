//! Fixed capture admission for IPv4 `VRRPv3` candidates

use std::num::NonZeroU8;

use super::{AND, EQUAL, LOAD_BYTE_INDEXED, Program, ipv4_multicast_payload};

#[cfg(test)]
#[path = "../../tests/filter/vrrp.rs"]
mod tests;

pub(super) fn vrrp(program: &mut Program, vrid: Option<NonZeroU8>) {
    // A non-initial fragment cannot reliably identify the original version
    ipv4_multicast_payload(
        program,
        [1, 0, 0x5e, 0, 0, 0x12],
        0xe000_0012,
        112,
        0x1fff,
        if vrid.is_some() { 2 } else { 1 },
    );

    // VRRPv2 may contain authentication data, so admit only the v3 nibble
    program.emit(LOAD_BYTE_INDEXED, 14);
    program.emit(AND, 0xf0);
    program.require(EQUAL, 0x30);
    if let Some(vrid) = vrid {
        program.emit(LOAD_BYTE_INDEXED, 15);
        program.require(EQUAL, u32::from(vrid.get()));
    }
    program.accept();
}
