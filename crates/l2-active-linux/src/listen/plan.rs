//! Multicast membership selection for scoped capture intents

use rscap::linux::l2::L2Socket;
use std::io;

use super::membership;
use crate::intent::ListenKind;

pub fn join(socket: L2Socket, ifindex: u32, kind: ListenKind) -> io::Result<L2Socket> {
    let joined = match kind {
        ListenKind::Discovery => membership::join_discovery(socket, ifindex),
        ListenKind::Stp => membership::join_stp(socket, ifindex),
        ListenKind::Vrrp { .. } => membership::join_vrrp(socket, ifindex),
        ListenKind::Hsrp { .. } => membership::join_hsrp(socket, ifindex),
        ListenKind::Dtp | ListenKind::Vtp => membership::join_cisco(socket, ifindex),
        ListenKind::Dot1xRelay => membership::join_pae(socket, ifindex),
        ListenKind::Isl => membership::join_isl(socket, ifindex),
        ListenKind::Mpls
        | ListenKind::Canary
        | ListenKind::CanarySingleTagged { .. }
        | ListenKind::CanaryDoubleTagged { .. } => Ok(socket),
    };
    joined.map_err(membership_error)
}

pub fn join_pae(socket: L2Socket, ifindex: u32) -> io::Result<L2Socket> {
    membership::join_pae(socket, ifindex).map_err(membership_error)
}

pub fn join_pvst(socket: L2Socket, ifindex: u32) -> io::Result<L2Socket> {
    membership::join_pvst(socket, ifindex).map_err(membership_error)
}

pub fn join_lacp(socket: L2Socket, ifindex: u32) -> io::Result<L2Socket> {
    membership::join_lacp(socket, ifindex).map_err(membership_error)
}

pub fn join_cisco(socket: L2Socket, ifindex: u32) -> io::Result<L2Socket> {
    membership::join_cisco(socket, ifindex).map_err(membership_error)
}

pub fn join_vrrp_v6(socket: L2Socket, ifindex: u32) -> io::Result<L2Socket> {
    membership::join_vrrp_v6(socket, ifindex).map_err(membership_error)
}

pub fn join_glbp(socket: L2Socket, ifindex: u32) -> io::Result<L2Socket> {
    membership::join_glbp(socket, ifindex).map_err(membership_error)
}

pub fn join_pae_and_unicast(socket: L2Socket, ifindex: u32, peer: [u8; 6]) -> io::Result<L2Socket> {
    membership::join_pae_and_unicast(socket, ifindex, peer).map_err(membership_error)
}

pub fn join_ipv6_all_nodes(socket: L2Socket, ifindex: u32) -> io::Result<L2Socket> {
    membership::join_ipv6_all_nodes(socket, ifindex).map_err(membership_error)
}

pub fn join_unicast(socket: L2Socket, ifindex: u32, addresses: &[[u8; 6]]) -> io::Result<L2Socket> {
    membership::join_unicast(socket, ifindex, addresses).map_err(membership_error)
}

fn membership_error(error: membership::MembershipError) -> io::Error {
    let kind = match &error {
        membership::MembershipError::Binding(source)
        | membership::MembershipError::Join { source, .. } => source.kind(),
    };
    io::Error::new(kind, error)
}
