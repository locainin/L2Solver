//! Fixed kernel admission profile for `HSRPv1` over IPv4

#[cfg(test)]
#[path = "../../tests/filter/hsrp.rs"]
mod tests;

use super::{
    EQUAL, GREATER_EQUAL, LOAD_BYTE_INDEXED, LOAD_HALF_INDEXED, Program, ipv4_multicast_payload,
};

const HSRP_PORT: u32 = 1985;

pub(super) fn hsrp(program: &mut Program, group: Option<u8>) {
    // A later fragment does not contain a UDP header; selected groups need an unfragmented datagram
    let fragment_bits = if group.is_some() { 0x3fff } else { 0x1fff };
    let minimum_udp = if group.is_some() { 15 } else { 9 };
    ipv4_multicast_payload(
        program,
        [1, 0, 0x5e, 0, 0, 2],
        0xe000_0002,
        17,
        fragment_bits,
        minimum_udp,
    );

    // Both declared lengths must cover every byte used for identification
    program.emit(LOAD_HALF_INDEXED, 14);
    program.require(EQUAL, HSRP_PORT);
    program.emit(LOAD_HALF_INDEXED, 16);
    program.require(EQUAL, HSRP_PORT);
    program.emit(LOAD_HALF_INDEXED, 18);
    program.require(GREATER_EQUAL, minimum_udp);
    program.emit(LOAD_BYTE_INDEXED, 22);
    program.require(EQUAL, 0);
    if let Some(group) = group {
        program.emit(LOAD_BYTE_INDEXED, 28);
        program.require(EQUAL, u32::from(group));
    }
    // Kernel packet loads reject an identifier that was not captured
    program.accept();
}
