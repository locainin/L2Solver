//! Classic BPF admission rules for Ethernet, IPv4, IPv6, DHCP, EAPOL, and canary scopes

use super::program::{
    AND, ANY_BITS, EQUAL, GREATER, GREATER_EQUAL, GREATER_EQUAL_INDEX, LOAD_BYTE, LOAD_HALF,
    LOAD_HALF_INDEXED, LOAD_HEADER_LENGTH, LOAD_WORD, LOAD_WORD_INDEXED, Label, PACKET_OUTGOING,
    PACKET_TYPE, Program, SUBTRACT_INDEX, VLAN_TAG_PRESENT,
};

pub(super) fn preamble(program: &mut Program) {
    // Reject offloaded VLAN frames before reading the visible Ethernet bytes
    program.emit(LOAD_WORD, VLAN_TAG_PRESENT);
    program.require(EQUAL, 0);
    // A raw tag remains outside the selected logical socket's frame scope
    program.emit(LOAD_HALF, 12);
    program.branch(EQUAL, 0x8100, Some(Label::Reject), None);
    program.branch(EQUAL, 0x88a8, Some(Label::Reject), None);
    // Sending is accounted separately; no outgoing frame enters capture
    program.emit(LOAD_WORD, PACKET_TYPE);
    program.branch(EQUAL, PACKET_OUTGOING, Some(Label::Reject), None);
}

pub(super) fn canary_tagged_preamble(program: &mut Program) {
    // VLAN offload can expose an access-port egress as untagged bytes; the HMAC
    // still binds an admitted frame to this one assessment
    program.emit(LOAD_WORD, PACKET_TYPE);
    program.branch(EQUAL, PACKET_OUTGOING, Some(Label::Reject), None);
}

pub(super) fn ethernet_type(program: &mut Program, value: u32) {
    program.load_eq(LOAD_HALF, 12, value);
}

pub(super) fn arp(program: &mut Program, source: u32, target: u32, local: [u8; 6]) {
    let (prefix, suffix) = mac_parts(local);
    ethernet_type(program, 0x0806);
    // Opcode identifies a reply even when other ARP header fields are malformed
    program.load_eq(LOAD_HALF, 20, 2);
    // Bind the sender and target addresses to this query's endpoints
    program.load_eq(LOAD_WORD, 28, target);
    program.load_eq(LOAD_WORD, 32, prefix);
    program.load_eq(LOAD_HALF, 36, suffix);
    program.load_eq(LOAD_WORD, 38, source);
    local_or_broadcast(program, local);
}

pub(super) fn ipv4_header(program: &mut Program, protocol: u32, fragment_mask: u32) {
    ethernet_type(program, 0x0800);
    // Byte 14 holds version (4) in the high nibble and IHL (5..=15) in the low nibble: 0x45..=0x4f
    program.emit(LOAD_BYTE, 14);
    program.require(GREATER_EQUAL, 0x45);
    program.branch(GREATER, 0x4f, Some(Label::Reject), None);
    program.load_eq(LOAD_BYTE, 23, protocol);
    program.emit(LOAD_HALF, 20);
    program.branch(ANY_BITS, fragment_mask, Some(Label::Reject), None);
    // X holds the IPv4 header length, including any options
    program.emit(LOAD_HEADER_LENGTH, 14);
}

pub(super) fn ipv4_multicast_payload(
    program: &mut Program,
    mac: [u8; 6],
    destination_ip: u32,
    protocol: u32,
    fragment_mask: u32,
    min_payload: u32,
) {
    local_address(program, mac);
    ipv4_header(program, protocol, fragment_mask);
    program.load_eq(LOAD_WORD, 30, destination_ip);
    program.emit(LOAD_HALF, 16);
    program.require(GREATER_EQUAL_INDEX, 0);
    program.emit(SUBTRACT_INDEX, 0);
    program.require(GREATER_EQUAL, min_payload);
}

pub(super) fn dhcp_udp(
    program: &mut Program,
    src_port: u32,
    dst_port: u32,
    scope: (u32, [u8; 6]),
    local: [u8; 6],
) {
    let (transaction, client_mac) = scope;
    let (prefix, suffix) = mac_parts(client_mac);
    ipv4_header(program, 17, 0x3fff);
    program.load_eq(LOAD_HALF_INDEXED, 14, src_port);
    program.load_eq(LOAD_HALF_INDEXED, 16, dst_port);
    program.load_eq(LOAD_WORD_INDEXED, 26, transaction);
    // Bind both transaction ID and client hardware address so one XID cannot admit other clients
    program.load_eq(LOAD_WORD_INDEXED, 50, prefix);
    program.load_eq(LOAD_HALF_INDEXED, 54, suffix);
    local_or_broadcast(program, local);
}

pub(super) fn dhcp_udp_load(program: &mut Program, local: [u8; 6], clients: &[[u8; 6]]) {
    ipv4_header(program, 17, 0x3fff);
    program.load_eq(LOAD_HALF_INDEXED, 14, 67);
    program.load_eq(LOAD_HALF_INDEXED, 16, 68);
    let (local_prefix, local_suffix) = mac_parts(local);
    // Admit broadcast replies, replies to the physical interface MAC, or replies to generated virtual clients
    program.emit(LOAD_WORD, 0);
    program.branch(
        EQUAL,
        u32::MAX,
        Some(Label::BroadcastDestination),
        Some(Label::LocalDestination),
    );
    program.mark(Label::BroadcastDestination);
    program.load_eq(LOAD_HALF, 4, u32::from(u16::MAX));
    program.accept();
    program.mark(Label::LocalDestination);
    program.branch(
        EQUAL,
        local_prefix,
        Some(Label::DhcpLocalSuffix),
        Some(Label::DhcpVirtualClients),
    );
    program.mark(Label::DhcpLocalSuffix);
    program.emit(LOAD_HALF, 4);
    program.branch(EQUAL, local_suffix, Some(Label::Accept), None);
    // Reload word 0 so a virtual client sharing local_prefix is still checked
    program.emit(LOAD_WORD, 0);
    program.mark(Label::DhcpVirtualClients);
    if let Some(&first_client) = clients.first() {
        let (virtual_prefix, _) = mac_parts(first_client);
        program.require(EQUAL, virtual_prefix);
        program.emit(LOAD_HALF, 4);
        for &mac in clients {
            let (_, suffix) = mac_parts(mac);
            program.branch(EQUAL, suffix, Some(Label::Accept), None);
        }
    }
    program.jump(Label::Reject);
    program.mark(Label::Accept);
    program.accept();
}

pub(super) fn ndp(program: &mut Program, source: [u8; 16], target: [u8; 16], local: [u8; 6]) {
    ethernet_type(program, 0x86dd);
    local_address(program, local);
    // Admit direct ICMPv6 advertisements addressed to the selected source
    program.load_eq(LOAD_BYTE, 20, 58);
    program.load_eq(LOAD_BYTE, 54, 136);
    ipv6_address(program, 38, source);
    ipv6_address(program, 62, target);
    program.accept();
}

pub(super) fn stp(program: &mut Program) {
    // Match the bridge group and 802.3 LLC envelope before reading a BPDU
    program.load_eq(LOAD_WORD, 0, 0x0180_c200);
    program.load_eq(LOAD_HALF, 4, 0);
    program.emit(LOAD_HALF, 12);
    program.branch(GREATER, 1500, Some(Label::Reject), None);
    program.load_eq(LOAD_BYTE, 14, 0x42);
    program.accept();
}

pub(super) fn discovery(program: &mut Program) {
    program.emit(LOAD_HALF, 12);
    program.branch(
        EQUAL,
        0x88cc,
        Some(Label::DiscoveryLldp),
        Some(Label::DiscoveryCdp),
    );
    // LLDP uses three fixed bridge multicast destinations
    program.mark(Label::DiscoveryLldp);
    program.load_eq(LOAD_WORD, 0, 0x0180_c200);
    program.emit(LOAD_HALF, 4);
    program.branch(EQUAL, 0, None, Some(Label::LldpSecondGroup));
    program.accept();
    program.mark(Label::LldpSecondGroup);
    program.branch(EQUAL, 3, None, Some(Label::LldpThirdGroup));
    program.accept();
    program.mark(Label::LldpThirdGroup);
    program.require(EQUAL, 14);
    program.accept();
    // CDP uses its own group with an LLC and SNAP protocol identifier
    program.mark(Label::DiscoveryCdp);
    cisco_snap(program, 0x2000);
}

pub(super) fn cisco_snap_header(program: &mut Program, dst_suffix: u32, protocol: u16) {
    program.load_eq(LOAD_WORD, 0, 0x0100_0ccc);
    program.load_eq(LOAD_HALF, 4, dst_suffix);
    // The SNAP signature must fit within the declared 802.3 payload
    program.emit(LOAD_HALF, 12);
    program.require(GREATER_EQUAL, 8);
    program.branch(GREATER, 1500, Some(Label::Reject), None);
    program.load_eq(LOAD_WORD, 14, 0xaaaa_0300);
    program.load_eq(LOAD_WORD, 18, 0x000c_0000 | u32::from(protocol));
}

pub(super) fn cisco_snap(program: &mut Program, protocol: u16) {
    cisco_snap_header(program, 0xcccc, protocol);
    program.accept();
}

pub(super) fn eapol_destination(program: &mut Program, local: [u8; 6], alternate: Option<[u8; 6]>) {
    let (prefix, suffix) = mac_parts(local);
    ethernet_type(program, 0x888e);
    // Frames may arrive at the PAE group, the pinned interface MAC, or one transparent peer MAC
    program.emit(LOAD_WORD, 0);
    program.branch(
        EQUAL,
        0x0180_c200,
        Some(Label::EapGroup),
        Some(Label::EapLocal),
    );
    program.mark(Label::EapGroup);
    program.load_eq(LOAD_HALF, 4, 3);
    program.jump(Label::EapType);
    program.mark(Label::EapLocal);
    if let Some(alternate) = alternate {
        let (alternate_prefix, alternate_suffix) = mac_parts(alternate);
        if alternate_prefix == prefix {
            // Same four-byte OUI prefix: check prefix once, then admit either two-byte suffix
            program.require(EQUAL, prefix);
            program.emit(LOAD_HALF, 4);
            program.branch(EQUAL, suffix, Some(Label::EapType), None);
            program.require(EQUAL, alternate_suffix);
        } else {
            program.branch(
                EQUAL,
                prefix,
                Some(Label::EapLocalSuffix),
                Some(Label::EapAlternate),
            );
            program.mark(Label::EapLocalSuffix);
            program.load_eq(LOAD_HALF, 4, suffix);
            program.jump(Label::EapType);
            program.mark(Label::EapAlternate);
            program.require(EQUAL, alternate_prefix);
            program.load_eq(LOAD_HALF, 4, alternate_suffix);
        }
    } else {
        program.require(EQUAL, prefix);
        program.load_eq(LOAD_HALF, 4, suffix);
    }
    program.mark(Label::EapType);
}

pub(super) fn dot1x(program: &mut Program, local: [u8; 6]) {
    eapol_destination(program, local, None);
    program.load_eq(LOAD_BYTE, 15, 0);
    // EAP code one is a Request
    program.load_eq(LOAD_BYTE, 18, 1);
    program.accept();
}

pub(super) fn dot1x_relay(program: &mut Program, local: [u8; 6], alternate: Option<[u8; 6]>) {
    eapol_destination(program, local, alternate);
    program.load_eq(LOAD_BYTE, 15, 0);
    // Only EAP Request, Response, Success, and Failure enter user space
    program.emit(LOAD_BYTE, 18);
    program.require(GREATER_EQUAL, 1);
    program.branch(GREATER, 4, Some(Label::Reject), None);
    program.accept();
}

pub(super) fn router_solicit(program: &mut Program, local: [u8; 6]) {
    let (prefix, suffix) = mac_parts(local);
    ethernet_type(program, 0x86dd);
    // Router Advertisements arrive either unicast to local MAC or to all-nodes multicast
    program.emit(LOAD_WORD, 0);
    program.branch(
        EQUAL,
        0x3333_0000,
        Some(Label::RaAllNodes),
        Some(Label::RaLocal),
    );
    program.mark(Label::RaAllNodes);
    program.load_eq(LOAD_HALF, 4, 1);
    program.jump(Label::RaBody);
    program.mark(Label::RaLocal);
    program.require(EQUAL, prefix);
    program.load_eq(LOAD_HALF, 4, suffix);
    program.mark(Label::RaBody);
    program.load_eq(LOAD_BYTE, 20, 58);
    program.load_eq(LOAD_BYTE, 54, 134);
    program.accept();
}

pub(super) fn dhcpv6(
    program: &mut Program,
    source: [u8; 16],
    transaction: [u8; 3],
    local: [u8; 6],
) {
    ethernet_type(program, 0x86dd);
    local_address(program, local);
    // UDP (17) carrying DHCPv6 Advertise (2) + matching 24-bit XID to our link-local source
    program.load_eq(LOAD_BYTE, 20, 17);
    ipv6_address(program, 38, source);
    program.load_eq(LOAD_HALF, 54, 547);
    program.load_eq(LOAD_HALF, 56, 546);
    program.load_eq(
        LOAD_WORD,
        62,
        u32::from_be_bytes([2, transaction[0], transaction[1], transaction[2]]),
    );
    program.accept();
}

pub(super) fn canary_rx(program: &mut Program, local: [u8; 6]) {
    ethernet_type(program, u32::from(l2_canary::ETHER_TYPE));
    local_or_broadcast(program, local);
}

pub(super) fn canary_single_tag_rx(program: &mut Program, local: [u8; 6], vlan: u16) {
    program.emit(LOAD_HALF, 12);
    program.branch(
        EQUAL,
        u32::from(l2_canary::ETHER_TYPE),
        Some(Label::CanaryDestination),
        Some(Label::CanaryTagged),
    );
    program.mark(Label::CanaryTagged);
    // A still holds the EtherType loaded at offset 12
    program.require(EQUAL, 0x8100);
    program.emit(LOAD_HALF, 14);
    program.emit(AND, 0x0fff);
    program.require(EQUAL, u32::from(vlan));
    // Requiring the canary EtherType immediately after the one tag rejects double stacks.
    program.load_eq(LOAD_HALF, 16, u32::from(l2_canary::ETHER_TYPE));
    program.mark(Label::CanaryDestination);
    local_or_broadcast(program, local);
}

pub(super) fn canary_double_tag_rx(
    program: &mut Program,
    local: [u8; 6],
    outer_vlan: u16,
    inner_vlan: u16,
) {
    program.emit(LOAD_HALF, 12);
    program.branch(
        EQUAL,
        u32::from(l2_canary::ETHER_TYPE),
        Some(Label::CanaryDestination),
        Some(Label::CanaryTagged),
    );
    program.mark(Label::CanaryTagged);
    // A still holds the outer EtherType loaded at offset 12
    program.require(EQUAL, 0x8100);
    program.emit(LOAD_HALF, 16);
    program.branch(
        EQUAL,
        u32::from(l2_canary::ETHER_TYPE),
        Some(Label::CanarySingleTag),
        Some(Label::CanaryDoubleTag),
    );
    program.mark(Label::CanarySingleTag);
    program.emit(LOAD_HALF, 14);
    program.emit(AND, 0x0fff);
    program.require(EQUAL, u32::from(inner_vlan));
    program.jump(Label::CanaryDestination);
    program.mark(Label::CanaryDoubleTag);
    // A still holds the inner EtherType loaded at offset 16
    program.require(EQUAL, 0x8100);
    program.emit(LOAD_HALF, 14);
    program.emit(AND, 0x0fff);
    program.require(EQUAL, u32::from(outer_vlan));
    program.emit(LOAD_HALF, 18);
    program.emit(AND, 0x0fff);
    program.require(EQUAL, u32::from(inner_vlan));
    program.load_eq(LOAD_HALF, 20, u32::from(l2_canary::ETHER_TYPE));
    program.mark(Label::CanaryDestination);
    local_or_broadcast(program, local);
}

pub(super) fn local_or_broadcast(program: &mut Program, local: [u8; 6]) {
    let (prefix, suffix) = mac_parts(local);
    // Some valid replies use broadcast Ethernet while naming the local client
    program.emit(LOAD_WORD, 0);
    program.branch(
        EQUAL,
        u32::MAX,
        Some(Label::BroadcastDestination),
        Some(Label::LocalDestination),
    );
    program.mark(Label::BroadcastDestination);
    program.load_eq(LOAD_HALF, 4, u32::from(u16::MAX));
    program.accept();
    program.mark(Label::LocalDestination);
    // A still holds the destination MAC prefix loaded at offset 0
    program.require(EQUAL, prefix);
    program.load_eq(LOAD_HALF, 4, suffix);
    program.accept();
}

pub(super) fn local_address(program: &mut Program, local: [u8; 6]) {
    let (prefix, suffix) = mac_parts(local);
    program.load_eq(LOAD_WORD, 0, prefix);
    program.load_eq(LOAD_HALF, 4, suffix);
}

fn ipv6_address(program: &mut Program, offset: u32, address: [u8; 16]) {
    // Compare the complete address as four network-order words
    let (words, _) = address.as_chunks::<4>();
    for (relative, part) in [0_u32, 4, 8, 12].into_iter().zip(words.iter().copied()) {
        program.load_eq(LOAD_WORD, offset + relative, u32::from_be_bytes(part));
    }
}

pub(super) fn mac_parts(mac: [u8; 6]) -> (u32, u32) {
    let [first, second, third, fourth, fifth, sixth] = mac;
    (
        u32::from_be_bytes([first, second, third, fourth]),
        u32::from(u16::from_be_bytes([fifth, sixth])),
    )
}
