//! Fixed packet admission filters for narrowly scoped helper operations

mod extended;
mod hsrp;
mod isl;
mod mpls;
mod switching;
mod vrrp;

use std::io;

use rscap::{
    filter::{BpfInstruction, PacketFilter},
    linux::l2::L2Socket,
};

use crate::intent::{Intent, IntentKind, ListenKind};

#[cfg(test)]
#[path = "../tests/filter/mod.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/filter/fixed_scopes.rs"]
mod scope_tests;

#[cfg(test)]
#[path = "../tests/filter/dhcp.rs"]
mod dhcp_tests;

// Classic BPF instructions load network-order values from the Ethernet frame
const LOAD_WORD: u16 = 0x20;
const LOAD_HALF: u16 = 0x28;
const LOAD_BYTE: u16 = 0x30;
const LOAD_HALF_INDEXED: u16 = 0x48;
const LOAD_WORD_INDEXED: u16 = 0x40;
const LOAD_BYTE_INDEXED: u16 = 0x50;
const LOAD_HEADER_LENGTH: u16 = 0xb1;
const SUBTRACT_INDEX: u16 = 0x1c;
const AND: u16 = 0x54;
const EQUAL: u16 = 0x15;
const GREATER: u16 = 0x25;
const GREATER_EQUAL: u16 = 0x35;
const GREATER_EQUAL_INDEX: u16 = 0x3d;
const ANY_BITS: u16 = 0x45;
const JUMP: u16 = 0x05;
const RETURN: u16 = 0x06;
const MAX_INSTRUCTIONS: usize = 128;
// Linux exposes a stripped VLAN tag through this classic BPF metadata offset
const VLAN_TAG_PRESENT: u32 = 0xffff_f030;
// Kernel packet direction is independent of spoofable Ethernet source bytes
const PACKET_TYPE: u32 = 0xffff_f004;
const PACKET_OUTGOING: u32 = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Label {
    Reject,
    BroadcastDestination,
    LocalDestination,
    DiscoveryLldp,
    DiscoveryCdp,
    LldpSecondGroup,
    LldpThirdGroup,
    EapGroup,
    EapLocal,
    EapLocalSuffix,
    EapAlternate,
    EapType,
    RaAllNodes,
    RaLocal,
    RaBody,
    CanaryTagged,
    CanarySingleTag,
    CanaryDoubleTag,
    CanaryDestination,
    DhcpLocalSuffix,
    DhcpVirtualClients,
    VxlanDestinationIp,
    EapolKeyDestinationSuffix,
    EapolKeyEnvelope,
    Accept,
}

#[derive(Clone, Copy)]
enum JumpField {
    True,
    False,
    Unconditional,
}

const LABEL_COUNT: usize = 25;

#[derive(Clone, Copy)]
struct Patch {
    instruction: usize,
    field: JumpField,
    label: Label,
}

// A small forward-only assembler keeps each fixed rule readable and verifiable
struct Program {
    code: Vec<BpfInstruction>,
    labels: [Option<usize>; LABEL_COUNT],
    patches: [Option<Patch>; MAX_INSTRUCTIONS],
    patch_count: usize,
    patch_overflow: bool,
}

impl Program {
    fn new() -> io::Result<Self> {
        let mut code = Vec::new();
        code.try_reserve_exact(MAX_INSTRUCTIONS)
            .map_err(io::Error::other)?;
        Ok(Self {
            code,
            labels: [None; LABEL_COUNT],
            patches: [None; MAX_INSTRUCTIONS],
            patch_count: 0,
            patch_overflow: false,
        })
    }

    fn emit(&mut self, code: u16, value: u32) {
        self.code.push(BpfInstruction {
            code,
            jt: 0,
            jf: 0,
            k: value,
        });
    }

    fn mark(&mut self, label: Label) {
        if let Some(slot) = self.labels.get_mut(label as usize) {
            *slot = Some(self.code.len());
        }
    }

    fn push_patch(&mut self, patch: Patch) {
        if let Some(slot) = self.patches.get_mut(self.patch_count) {
            *slot = Some(patch);
            self.patch_count += 1;
        } else {
            self.patch_overflow = true;
        }
    }

    fn branch(&mut self, code: u16, value: u32, yes: Option<Label>, no: Option<Label>) {
        let index = self.code.len();
        self.emit(code, value);
        if let Some(label) = yes {
            self.push_patch(Patch {
                instruction: index,
                field: JumpField::True,
                label,
            });
        }
        if let Some(label) = no {
            self.push_patch(Patch {
                instruction: index,
                field: JumpField::False,
                label,
            });
        }
    }

    fn require(&mut self, code: u16, value: u32) {
        self.branch(code, value, None, Some(Label::Reject));
    }

    fn load_eq(&mut self, load: u16, offset: u32, value: u32) {
        self.emit(load, offset);
        self.require(EQUAL, value);
    }

    fn jump(&mut self, label: Label) {
        let index = self.code.len();
        self.emit(JUMP, 0);
        self.push_patch(Patch {
            instruction: index,
            field: JumpField::Unconditional,
            label,
        });
    }

    fn accept(&mut self) {
        self.emit(RETURN, u32::MAX);
    }

    fn finish(mut self) -> io::Result<Vec<BpfInstruction>> {
        self.mark(Label::Reject);
        self.emit(RETURN, 0);
        if self.patch_overflow || self.code.len() > MAX_INSTRUCTIONS {
            return Err(io::Error::other(
                "packet filter exceeds maximum instruction budget",
            ));
        }
        for patch in self
            .patches
            .iter()
            .take(self.patch_count)
            .filter_map(|slot| *slot)
        {
            let target = self
                .labels
                .get(patch.label as usize)
                .copied()
                .flatten()
                .ok_or_else(|| io::Error::other("missing packet-filter label"))?;
            let offset = target
                .checked_sub(patch.instruction + 1)
                .ok_or_else(|| io::Error::other("packet-filter branch is not forward"))?;
            let instruction = self
                .code
                .get_mut(patch.instruction)
                .ok_or_else(|| io::Error::other("invalid packet-filter branch"))?;
            match patch.field {
                JumpField::True => {
                    instruction.jt = u8::try_from(offset).map_err(io::Error::other)?;
                }
                JumpField::False => {
                    instruction.jf = u8::try_from(offset).map_err(io::Error::other)?;
                }
                JumpField::Unconditional => {
                    instruction.k = u32::try_from(offset).map_err(io::Error::other)?;
                }
            }
        }
        Ok(self.code)
    }
}

/// Install and lock the operation's fixed filter before binding the socket
pub fn attach(socket: &L2Socket, intent: &Intent) -> io::Result<()> {
    let mut filter = PacketFilter::from_vec(instructions(intent)?);
    socket.set_filter(&mut filter)?;
    socket.lock_filter()
}

#[expect(
    clippy::too_many_lines,
    reason = "the fixed protocol-to-filter dispatch is kept in one exhaustive match"
)]
fn instructions(intent: &Intent) -> io::Result<Vec<BpfInstruction>> {
    let mut program = Program::new()?;
    if matches!(
        intent.kind(),
        IntentKind::Listen(
            ListenKind::CanarySingleTagged { .. } | ListenKind::CanaryDoubleTagged { .. },
        ) | IntentKind::Extended(crate::intent::ExtendedIntentKind::ProviderQinQMonitor { .. })
    ) {
        canary_tagged_preamble(&mut program);
    } else {
        preamble(&mut program);
    }
    match intent.kind() {
        IntentKind::Arp { source, target } => arp(
            &mut program,
            u32::from_be_bytes(source.octets()),
            u32::from_be_bytes(target.octets()),
            intent.source_mac().bytes(),
        ),
        IntentKind::Dhcp { transaction } => {
            let local = intent.source_mac().bytes();
            dhcp_udp(&mut program, 67, 68, (transaction.get(), local), local);
        }
        IntentKind::DhcpDiscoverLoad { clients, .. } => {
            dhcp_udp_load(&mut program, intent.source_mac().bytes(), clients);
        }
        IntentKind::DhcpRogueServer { scope, .. } => {
            dhcp_udp(
                &mut program,
                68,
                67,
                (scope.transaction().get(), scope.client_mac().bytes()),
                intent.source_mac().bytes(),
            );
        }
        IntentKind::Ndp { source, target, .. } => ndp(
            &mut program,
            source.octets(),
            target.octets(),
            intent.source_mac().bytes(),
        ),
        IntentKind::Dot1x => dot1x(&mut program, intent.source_mac().bytes()),
        IntentKind::Dot1xRelay {
            ingress_source,
            transparent,
            ..
        } => {
            dot1x_relay(
                &mut program,
                intent.source_mac().bytes(),
                transparent.then(|| ingress_source.bytes()),
            );
        }
        IntentKind::Listen(ListenKind::Dot1xRelay) => {
            dot1x_relay(&mut program, intent.source_mac().bytes(), None);
        }
        IntentKind::Listen(ListenKind::Discovery)
        | IntentKind::CdpAdvertiseProbe { .. }
        | IntentKind::CdpLoadProbe { .. } => {
            discovery(&mut program);
        }
        IntentKind::Listen(ListenKind::Stp)
        | IntentKind::StpGuardProbe
        | IntentKind::StpTcnProbe => stp(&mut program),
        IntentKind::Listen(ListenKind::Vrrp { vrid }) => vrrp::vrrp(&mut program, *vrid),
        IntentKind::Listen(ListenKind::Hsrp { group }) => hsrp::hsrp(&mut program, *group),
        IntentKind::HsrpActiveProbe { group, .. } => {
            hsrp::hsrp(&mut program, Some(*group));
        }
        IntentKind::Listen(ListenKind::Dtp) | IntentKind::DtpProbe { .. } => {
            switching::dtp(&mut program);
        }
        IntentKind::Listen(ListenKind::Vtp)
        | IntentKind::VtpAddVlanProbe { .. }
        | IntentKind::VtpAddVlanTransaction { .. }
        | IntentKind::VtpDeleteVlanTransaction { .. } => {
            switching::vtp(&mut program);
        }
        IntentKind::Listen(ListenKind::Mpls)
        | IntentKind::MplsUdpProbe { .. }
        | IntentKind::MplsTcpSynProbe { .. }
        | IntentKind::MplsIcmpEchoProbe { .. } => {
            mpls::mpls(&mut program, intent.source_mac().bytes());
        }
        IntentKind::Listen(ListenKind::Isl) => isl::isl(&mut program),
        IntentKind::Listen(ListenKind::Canary) => {
            canary_rx(&mut program, intent.source_mac().bytes());
        }
        IntentKind::Listen(ListenKind::CanarySingleTagged { vlan }) => {
            canary_single_tag_rx(&mut program, intent.source_mac().bytes(), *vlan);
        }
        IntentKind::Listen(ListenKind::CanaryDoubleTagged {
            outer_vlan,
            inner_vlan,
        }) => canary_double_tag_rx(
            &mut program,
            intent.source_mac().bytes(),
            *outer_vlan,
            *inner_vlan,
        ),
        IntentKind::RouterSolicit { .. } => {
            router_solicit(&mut program, intent.source_mac().bytes());
        }
        IntentKind::Dhcpv6 {
            source,
            transaction,
        } => dhcpv6(
            &mut program,
            source.octets(),
            *transaction,
            intent.source_mac().bytes(),
        ),
        IntentKind::CanaryTx { .. } | IntentKind::DhcpRelease { .. } => {
            program.jump(Label::Reject);
        }
        IntentKind::Extended(kind) => {
            extended::apply(&mut program, kind, intent.source_mac().bytes());
        }
    }
    program.finish()
}

fn preamble(program: &mut Program) {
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

fn canary_tagged_preamble(program: &mut Program) {
    // VLAN offload can expose an access-port egress as untagged bytes; the HMAC
    // still binds an admitted frame to this one assessment
    program.emit(LOAD_WORD, PACKET_TYPE);
    program.branch(EQUAL, PACKET_OUTGOING, Some(Label::Reject), None);
}

fn ethernet_type(program: &mut Program, value: u32) {
    program.load_eq(LOAD_HALF, 12, value);
}

fn arp(program: &mut Program, source: u32, target: u32, local: [u8; 6]) {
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

fn ipv4_header(program: &mut Program, protocol: u32, fragment_mask: u32) {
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

fn ipv4_multicast_payload(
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

fn dhcp_udp(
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

fn dhcp_udp_load(program: &mut Program, local: [u8; 6], clients: &[[u8; 6]]) {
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

fn ndp(program: &mut Program, source: [u8; 16], target: [u8; 16], local: [u8; 6]) {
    ethernet_type(program, 0x86dd);
    local_address(program, local);
    // Admit direct ICMPv6 advertisements addressed to the selected source
    program.load_eq(LOAD_BYTE, 20, 58);
    program.load_eq(LOAD_BYTE, 54, 136);
    ipv6_address(program, 38, source);
    ipv6_address(program, 62, target);
    program.accept();
}

fn stp(program: &mut Program) {
    // Match the bridge group and 802.3 LLC envelope before reading a BPDU
    program.load_eq(LOAD_WORD, 0, 0x0180_c200);
    program.load_eq(LOAD_HALF, 4, 0);
    program.emit(LOAD_HALF, 12);
    program.branch(GREATER, 1500, Some(Label::Reject), None);
    program.load_eq(LOAD_BYTE, 14, 0x42);
    program.accept();
}

fn discovery(program: &mut Program) {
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

fn cisco_snap_header(program: &mut Program, dst_suffix: u32, protocol: u16) {
    program.load_eq(LOAD_WORD, 0, 0x0100_0ccc);
    program.load_eq(LOAD_HALF, 4, dst_suffix);
    // The SNAP signature must fit within the declared 802.3 payload
    program.emit(LOAD_HALF, 12);
    program.require(GREATER_EQUAL, 8);
    program.branch(GREATER, 1500, Some(Label::Reject), None);
    program.load_eq(LOAD_WORD, 14, 0xaaaa_0300);
    program.load_eq(LOAD_WORD, 18, 0x000c_0000 | u32::from(protocol));
}

fn cisco_snap(program: &mut Program, protocol: u16) {
    cisco_snap_header(program, 0xcccc, protocol);
    program.accept();
}

fn eapol_destination(program: &mut Program, local: [u8; 6], alternate: Option<[u8; 6]>) {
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

fn dot1x(program: &mut Program, local: [u8; 6]) {
    eapol_destination(program, local, None);
    program.load_eq(LOAD_BYTE, 15, 0);
    // EAP code one is a Request
    program.load_eq(LOAD_BYTE, 18, 1);
    program.accept();
}

fn dot1x_relay(program: &mut Program, local: [u8; 6], alternate: Option<[u8; 6]>) {
    eapol_destination(program, local, alternate);
    program.load_eq(LOAD_BYTE, 15, 0);
    // Only EAP Request, Response, Success, and Failure enter user space
    program.emit(LOAD_BYTE, 18);
    program.require(GREATER_EQUAL, 1);
    program.branch(GREATER, 4, Some(Label::Reject), None);
    program.accept();
}

fn router_solicit(program: &mut Program, local: [u8; 6]) {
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

fn dhcpv6(program: &mut Program, source: [u8; 16], transaction: [u8; 3], local: [u8; 6]) {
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

fn canary_rx(program: &mut Program, local: [u8; 6]) {
    ethernet_type(program, u32::from(l2_canary::ETHER_TYPE));
    local_or_broadcast(program, local);
}

fn canary_single_tag_rx(program: &mut Program, local: [u8; 6], vlan: u16) {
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

fn canary_double_tag_rx(program: &mut Program, local: [u8; 6], outer_vlan: u16, inner_vlan: u16) {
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

fn local_or_broadcast(program: &mut Program, local: [u8; 6]) {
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

fn local_address(program: &mut Program, local: [u8; 6]) {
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

fn mac_parts(mac: [u8; 6]) -> (u32, u32) {
    let [first, second, third, fourth, fifth, sixth] = mac;
    (
        u32::from_be_bytes([first, second, third, fourth]),
        u32::from(u16::from_be_bytes([fifth, sixth])),
    )
}
