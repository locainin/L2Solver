//! Scoped multicast and unicast membership for an owned, already-bound packet socket

use std::{fmt, io, os::fd::AsRawFd};

use nix::sys::socket::{SockaddrStorage, getsockname, setsockopt};
use nix::{libc, setsockopt_impl, sockopt_impl};
use rscap::linux::l2::L2Socket;

use crate::intent::{ListenKind, MembershipPlan};

#[cfg(test)]
#[path = "../../tests/listen/membership.rs"]
mod tests;

const STP_GROUP: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 0];
const PVST_GROUP: [u8; 6] = [1, 0, 0x0c, 0xcc, 0xcc, 0xcd];
const LACP_GROUP: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 2];
const PAE_GROUP: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 3];
const VRRP_GROUP: [u8; 6] = [1, 0, 0x5e, 0, 0, 0x12];
const VRRP_V6_GROUP: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x12];
const HSRP_GROUP: [u8; 6] = [1, 0, 0x5e, 0, 0, 2];
const GLBP_GROUP: [u8; 6] = [1, 0, 0x5e, 0, 0, 0x66];
const CISCO_GROUP: [u8; 6] = [1, 0, 0x0c, 0xcc, 0xcc, 0xcc];
const IPV6_ALL_NODES_GROUP: [u8; 6] = [0x33, 0x33, 0, 0, 0, 1];
const DISCOVERY_GROUPS: [[u8; 6]; 4] =
    [[1, 0x80, 0xc2, 0, 0, 14], PAE_GROUP, STP_GROUP, CISCO_GROUP];

fn isl_groups() -> impl Iterator<Item = [u8; 6]> {
    (0_u8..16).flat_map(|user| [[1, 0, 0x0c, 0, 0, user], [3, 0, 0x0c, 0, 0, user]])
}

// The nix wrapper passes a fully initialized packet_mreq to Linux setsockopt
nix::sockopt_impl!(
    PacketAddMembership,
    SetOnly,
    nix::libc::SOL_PACKET,
    nix::libc::PACKET_ADD_MEMBERSHIP,
    nix::libc::packet_mreq
);

/// A bound socket could not join every selected protocol multicast group
#[derive(Debug)]
pub(super) enum MembershipError {
    /// The supplied interface index or socket binding was invalid
    Binding(io::Error),
    /// A membership call failed after the reported number of earlier joins
    Join {
        joined: usize,
        address: [u8; 6],
        source: io::Error,
    },
}

impl fmt::Display for MembershipError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Binding(source) => write!(output, "invalid listen socket binding: {source}"),
            Self::Join {
                joined,
                address,
                source,
            } => write!(
                output,
                "packet membership join {address:02x?} failed after {joined} successful joins: {source}"
            ),
        }
    }
}

impl std::error::Error for MembershipError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Binding(source) | Self::Join { source, .. } => Some(source),
        }
    }
}

/// Join only the fixed multicast or unicast groups required by `plan`, closing the socket on failure
pub fn join_plan(
    socket: L2Socket,
    ifindex: u32,
    plan: MembershipPlan,
    unicast: &[[u8; 6]],
) -> io::Result<L2Socket> {
    let joined = match plan {
        MembershipPlan::None
        | MembershipPlan::Listen(
            ListenKind::Mpls
            | ListenKind::Canary
            | ListenKind::CanarySingleTagged { .. }
            | ListenKind::CanaryDoubleTagged { .. },
        ) => Ok(socket),
        MembershipPlan::Listen(ListenKind::Discovery) => {
            join_multicast(socket, ifindex, DISCOVERY_GROUPS)
        }
        MembershipPlan::Listen(ListenKind::Stp) => join_multicast(socket, ifindex, [STP_GROUP]),
        MembershipPlan::Listen(ListenKind::Vrrp { .. }) => {
            join_multicast(socket, ifindex, [VRRP_GROUP])
        }
        MembershipPlan::Listen(ListenKind::Hsrp { .. }) => {
            join_multicast(socket, ifindex, [HSRP_GROUP])
        }
        MembershipPlan::Listen(ListenKind::Dtp | ListenKind::Vtp) | MembershipPlan::Cisco => {
            join_multicast(socket, ifindex, [CISCO_GROUP])
        }
        MembershipPlan::Listen(ListenKind::Dot1xRelay) | MembershipPlan::Pae => {
            join_multicast(socket, ifindex, [PAE_GROUP])
        }
        MembershipPlan::Listen(ListenKind::Isl) => join_multicast(socket, ifindex, isl_groups()),
        MembershipPlan::Pvst => join_multicast(socket, ifindex, [PVST_GROUP]),
        MembershipPlan::Lacp => join_multicast(socket, ifindex, [LACP_GROUP]),
        MembershipPlan::VrrpV6 => join_multicast(socket, ifindex, [VRRP_V6_GROUP]),
        MembershipPlan::Glbp => join_multicast(socket, ifindex, [GLBP_GROUP]),
        MembershipPlan::Ipv6AllNodes => join_multicast(socket, ifindex, [IPV6_ALL_NODES_GROUP]),
        MembershipPlan::PaeAndUnicast(peer) => join_entries(
            socket,
            ifindex,
            [
                (PAE_GROUP, libc::PACKET_MR_MULTICAST),
                (peer, libc::PACKET_MR_UNICAST),
            ],
        ),
        MembershipPlan::Unicast => join_entries(
            socket,
            ifindex,
            unicast
                .iter()
                .copied()
                .map(|mac| (mac, libc::PACKET_MR_UNICAST)),
        ),
    };
    joined.map_err(membership_error)
}

fn membership_error(error: MembershipError) -> io::Error {
    let kind = match &error {
        MembershipError::Binding(source) | MembershipError::Join { source, .. } => source.kind(),
    };
    io::Error::new(kind, error)
}

fn join_multicast(
    socket: L2Socket,
    ifindex: u32,
    groups: impl IntoIterator<Item = [u8; 6]>,
) -> Result<L2Socket, MembershipError> {
    join_entries(
        socket,
        ifindex,
        groups
            .into_iter()
            .map(|address| (address, libc::PACKET_MR_MULTICAST)),
    )
}

fn join_entries(
    socket: L2Socket,
    ifindex: u32,
    entries: impl IntoIterator<Item = ([u8; 6], i32)>,
) -> Result<L2Socket, MembershipError> {
    let index = verify_binding(&socket, ifindex).map_err(MembershipError::Binding)?;
    join_with(entries, |address, kind| {
        let mr_type = u16::try_from(kind).map_err(io::Error::other)?;
        add_membership(&socket, index, mr_type, address)
    })?;
    // Ownership reaches the caller only after every fixed membership succeeded
    Ok(socket)
}

fn join_with(
    entries: impl IntoIterator<Item = ([u8; 6], i32)>,
    mut join: impl FnMut([u8; 6], i32) -> io::Result<()>,
) -> Result<(), MembershipError> {
    for (joined, (address, kind)) in entries.into_iter().enumerate() {
        if let Err(source) = join(address, kind) {
            return Err(MembershipError::Join {
                joined,
                address,
                source,
            });
        }
    }
    Ok(())
}

fn add_membership(
    socket: &L2Socket,
    mr_ifindex: i32,
    mr_type: u16,
    address: [u8; 6],
) -> io::Result<()> {
    let [first, second, third, fourth, fifth, sixth] = address;
    let request = libc::packet_mreq {
        mr_ifindex,
        mr_type,
        mr_alen: 6,
        mr_address: [first, second, third, fourth, fifth, sixth, 0, 0],
    };
    setsockopt(socket, PacketAddMembership, &request).map_err(io::Error::from)
}

fn verify_binding(socket: &L2Socket, ifindex: u32) -> io::Result<i32> {
    let index = checked_ifindex(ifindex)?;
    let address: SockaddrStorage = getsockname(socket.as_raw_fd()).map_err(io::Error::from)?;
    let bound = address
        .as_link_addr()
        .and_then(|value| u32::try_from(value.ifindex()).ok());
    if bound != Some(ifindex) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "packet socket is bound to a different interface",
        ));
    }
    Ok(index)
}

fn checked_ifindex(ifindex: u32) -> io::Result<i32> {
    i32::try_from(ifindex)
        .ok()
        .filter(|index| *index > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index"))
}
