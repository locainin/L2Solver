//! Protocol-to-BPF filter dispatch and socket filter locking

use std::io;

use rscap::{
    filter::{BpfInstruction, PacketFilter},
    linux::l2::L2Socket,
};

use crate::intent::{Intent, IntentKind, ListenKind};

use super::{
    extended, hsrp, isl, mpls,
    program::{Label, Program},
    rules::{
        arp, canary_double_tag_rx, canary_rx, canary_single_tag_rx, canary_tagged_preamble,
        dhcp_udp, dhcp_udp_load, dhcpv6, discovery, dot1x, dot1x_relay, ndp, preamble,
        router_solicit, stp,
    },
    switching, vrrp,
};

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
pub(super) fn instructions(intent: &Intent) -> io::Result<Vec<BpfInstruction>> {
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
