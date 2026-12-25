//! Fixed packet admission filters for narrowly scoped helper operations

mod dispatch;
mod extended;
mod hsrp;
mod isl;
mod mpls;
mod program;
mod rules;
mod switching;
mod vrrp;

#[cfg(test)]
#[path = "../../tests/filter/mod.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/filter/fixed_scopes.rs"]
mod scope_tests;

#[cfg(test)]
#[path = "../../tests/filter/dhcp.rs"]
mod dhcp_tests;

pub use dispatch::attach;

#[cfg(test)]
use dispatch::instructions;
use program::{
    AND, EQUAL, GREATER, GREATER_EQUAL, LOAD_BYTE, LOAD_BYTE_INDEXED, LOAD_HALF, LOAD_HALF_INDEXED,
    LOAD_WORD, LOAD_WORD_INDEXED, Label, Program,
};
#[cfg(test)]
use program::{
    ANY_BITS, GREATER_EQUAL_INDEX, JUMP, LOAD_HEADER_LENGTH, MAX_INSTRUCTIONS, PACKET_OUTGOING,
    PACKET_TYPE, RETURN, SUBTRACT_INDEX, VLAN_TAG_PRESENT,
};
use rules::{
    cisco_snap, cisco_snap_header, discovery, eapol_destination, ethernet_type, ipv4_header,
    ipv4_multicast_payload, local_address, local_or_broadcast, mac_parts, stp,
};
#[cfg(test)]
use rules::{dhcp_udp, dhcp_udp_load, preamble};
