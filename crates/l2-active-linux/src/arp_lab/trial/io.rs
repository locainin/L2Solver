use std::{
    fs::File,
    io::{self, IoSliceMut, Read},
    net::{SocketAddr, SocketAddrV4, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
};

use nix::sys::socket::{MsgFlags, SockaddrStorage, getsockname, recvmsg};
use rscap::{
    Interface,
    linux::{addr::L2Protocol, l2::L2Socket},
};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

use super::{DESTINATION, SOURCE, capture::Budget};
use crate::arp_lab::{
    inventory,
    manifest::{ROLE_MACS, RoleIdentity},
    neighbor,
};

const NSFS_MAGIC: u64 = 0x6e73_6673;
const MAX_FRAME: usize = 2048;
const ARP_TABLE_LIMIT: u64 = 65_536;
const UDP_TABLE_LIMIT: u64 = 65_536;

// All operations return to the supervisor network namespace before returning
pub(super) struct Namespaces<'a> {
    original: File,
    roles: [&'a File; 3],
    poisoned: bool,
}

impl<'a> Namespaces<'a> {
    pub(super) fn new(roles: [&'a File; 3], identities: &[RoleIdentity; 3]) -> io::Result<Self> {
        let original = File::open("/proc/thread-self/ns/net")?;
        let original_id = namespace_id(&original)?;
        let mut seen = vec![original_id];
        for ((file, role), mac) in roles.iter().zip(identities).zip(ROLE_MACS) {
            let id = namespace_id(file)?;
            if id != (role.namespace.device, role.namespace.inode)
                || role.interface_index == 0
                || role.mac != mac
                || seen.contains(&id)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid ARP lab role namespace",
                ));
            }
            seen.push(id);
        }
        Ok(Self {
            original,
            roles,
            poisoned: false,
        })
    }

    pub(super) fn in_role<T>(
        &mut self,
        role: usize,
        action: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        if self.poisoned {
            return Err(io::Error::other(
                "supervisor network namespace was not restored",
            ));
        }
        let target = self
            .roles
            .get(role)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ARP lab role"))?;
        move_into_link_name_space(target.as_fd(), Some(LinkNameSpaceType::Network))?;
        let result = action();
        // A failed return leaves this process in a role namespace and is fatal
        if let Err(error) =
            move_into_link_name_space(self.original.as_fd(), Some(LinkNameSpaceType::Network))
        {
            self.poisoned = true;
            return Err(io::Error::other(format!(
                "failed to restore supervisor network namespace: {error}"
            )));
        }
        result
    }

    pub(super) const fn poisoned(&self) -> bool {
        self.poisoned
    }

    pub(super) fn udp_drops(&mut self, socket: &UdpSocket) -> io::Result<u64> {
        let inode = rustix::fs::fstat(socket)?.st_ino;
        self.in_role(1, || {
            let mut bytes = Vec::new();
            File::open("/proc/thread-self/net/udp")?
                .take(UDP_TABLE_LIMIT + 1)
                .read_to_end(&mut bytes)?;
            parse_udp_drops(&bytes, inode)
        })
    }

    pub(super) fn neighbor(&mut self) -> io::Result<Option<[u8; 6]>> {
        self.in_role(0, || {
            let mut bytes = Vec::new();
            File::open("/proc/thread-self/net/arp")?
                .take(ARP_TABLE_LIMIT + 1)
                .read_to_end(&mut bytes)?;
            neighbor::parse(&bytes, *DESTINATION.ip(), inventory::INTERFACES[0])
        })
    }
}

fn namespace_id(file: &File) -> io::Result<(u64, u64)> {
    if u64::try_from(rustix::fs::fstatfs(file)?.f_type).ok() != Some(NSFS_MAGIC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "role descriptor is not nsfs",
        ));
    }
    let metadata = file.metadata()?;
    let expected = format!("net:[{}]", metadata.ino());
    let actual = std::fs::read_link(format!("/proc/thread-self/fd/{}", file.as_raw_fd()))?;
    if actual.as_os_str() != expected.as_str() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "role descriptor is not a network namespace",
        ));
    }
    Ok((metadata.dev(), metadata.ino()))
}

pub(super) struct Sockets {
    pub(super) source: UdpSocket,
    pub(super) subject: UdpSocket,
    pub(super) observer_raw: L2Socket,
    pub(super) subject_raw: L2Socket,
    pub(super) conflict_raw: L2Socket,
}

impl Sockets {
    pub(super) fn open(
        namespaces: &mut Namespaces<'_>,
        roles: &[RoleIdentity; 3],
    ) -> io::Result<Self> {
        let (source, observer_raw) = namespaces.in_role(0, || {
            Ok((udp(SOURCE)?, raw(0, roles[0].interface_index, true)?))
        })?;
        let (subject, subject_raw) = namespaces.in_role(1, || {
            Ok((udp(DESTINATION)?, raw(1, roles[1].interface_index, false)?))
        })?;
        let conflict_raw = namespaces.in_role(2, || raw(2, roles[2].interface_index, true))?;
        Ok(Self {
            source,
            subject,
            observer_raw,
            subject_raw,
            conflict_raw,
        })
    }
}

fn udp(address: SocketAddrV4) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address)?;
    socket.set_nonblocking(true)?;
    if socket.local_addr()? != SocketAddr::V4(address) {
        return Err(io::Error::other("UDP socket bound to a different address"));
    }
    Ok(socket)
}

fn raw(role: usize, expected_index: u32, capture: bool) -> io::Result<L2Socket> {
    let name = inventory::INTERFACES
        .get(role)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ARP lab role"))?;
    let interface = Interface::new(name)?;
    if interface.index()? != expected_index {
        return Err(io::Error::other("ARP lab interface index changed"));
    }
    let socket = L2Socket::new()?;
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    socket.set_nonblocking(true)?;
    // rscap passes the protocol field to Linux without changing byte order
    let protocol = if capture {
        u16::try_from(nix::libc::ETH_P_ALL)
            .map_err(io::Error::other)?
            .to_be()
    } else {
        0
    };
    socket.bind(interface, L2Protocol::Other(protocol))?;
    let bound: SockaddrStorage = getsockname(socket.as_raw_fd()).map_err(crate_errno)?;
    if bound
        .as_link_addr()
        .and_then(|address| u32::try_from(address.ifindex()).ok())
        != Some(expected_index)
    {
        return Err(io::Error::other(
            "packet socket bound to a different interface",
        ));
    }
    Ok(socket)
}

pub(super) struct Datagram {
    pub(super) source: SocketAddrV4,
    pub(super) local: SocketAddrV4,
    pub(super) payload: Vec<u8>,
}

pub(super) fn receive_udp(socket: &UdpSocket) -> io::Result<Option<Datagram>> {
    // The extra byte detects a datagram that only starts with a valid marker
    let mut data = [0; l2_canary::UDP_WIRE_LEN + 1];
    let (length, source) = match socket.recv_from(&mut data) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(error) => return Err(error),
    };
    if length > l2_canary::UDP_WIRE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized UDP marker",
        ));
    }
    let (SocketAddr::V4(source), SocketAddr::V4(local)) = (source, socket.local_addr()?) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-IPv4 UDP marker",
        ));
    };
    Ok(Some(Datagram {
        source,
        local,
        payload: data
            .get(..length)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UDP length"))?
            .to_vec(),
    }))
}

pub(super) fn receive_frame(
    socket: &L2Socket,
    index: u32,
    budget: &mut Budget,
) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = [0; MAX_FRAME];
    let mut iov = [IoSliceMut::new(&mut bytes)];
    let message = match recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        None,
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_TRUNC,
    ) {
        Ok(message) => message,
        Err(nix::errno::Errno::EAGAIN) => return Ok(None),
        Err(error) => return Err(crate_errno(error)),
    };
    budget.charge(message.bytes)?;
    if message.bytes > MAX_FRAME || message.flags.contains(MsgFlags::MSG_TRUNC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated packet capture",
        ));
    }
    let address = message
        .address
        .and_then(|value| value.as_link_addr().copied())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing packet interface"))?;
    if u32::try_from(address.ifindex()).ok() != Some(index) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packet captured on a different interface",
        ));
    }
    let length = message.bytes;
    match address.pkttype() {
        0..=3 => Ok(Some(
            bytes
                .get(..length)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid capture length")
                })?
                .to_vec(),
        )),
        4 => Ok(Some(Vec::new())),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown packet direction",
        )),
    }
}

pub(super) fn no_loss(socket: &L2Socket) -> io::Result<()> {
    if socket.packet_stats()?.dropped() != 0 {
        return Err(io::Error::other("packet capture dropped frames"));
    }
    Ok(())
}

fn crate_errno(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

// The kernel counts queue and checksum drops on the socket even without a later receipt
pub(super) fn parse_udp_drops(input: &[u8], inode: u64) -> io::Result<u64> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid kernel UDP table");
    if input.is_empty() || u64::try_from(input.len()).map_err(io::Error::other)? > UDP_TABLE_LIMIT {
        return Err(invalid());
    }
    let text = std::str::from_utf8(input).map_err(|_| invalid())?;
    let mut lines = text.lines();
    let header = [
        "sl",
        "local_address",
        "rem_address",
        "st",
        "tx_queue",
        "rx_queue",
        "tr",
        "tm->when",
        "retrnsmt",
        "uid",
        "timeout",
        "inode",
        "ref",
        "pointer",
        "drops",
    ];
    if !lines
        .next()
        .is_some_and(|line| line.split_ascii_whitespace().eq(header))
    {
        return Err(invalid());
    }
    let mut drops = None;
    for line in lines {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() != 13 {
            return Err(invalid());
        }
        let found = fields
            .get(9)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(invalid)?;
        if found == inode {
            if drops.is_some() {
                return Err(invalid());
            }
            drops = Some(
                fields
                    .get(12)
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(invalid)?,
            );
        }
    }
    drops.ok_or_else(invalid)
}
