//! Linux packet socket acquisition and ancillary metadata

use crate::interface::LiveInterfaceIdentity;
use l2_capture::{CapturedFrame, LinkType, MAX_FRAME_LENGTH};
use nix::{
    libc, setsockopt_impl, sockopt_impl,
    sys::socket::{
        ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt,
        sockopt::ReceiveTimestamp,
    },
};
use rscap::{
    Interface,
    linux::{addr::L2Protocol, l2::L2Socket},
};
use std::{
    io::{self, IoSliceMut},
    os::fd::AsRawFd,
};

#[cfg(test)]
#[path = "../tests/receive/auxiliary.rs"]
mod tests;

sockopt_impl!(
    PacketAuxdata,
    SetOnly,
    libc::SOL_PACKET,
    libc::PACKET_AUXDATA,
    bool
);
sockopt_impl!(
    IgnoreOutgoing,
    SetOnly,
    libc::SOL_PACKET,
    libc::PACKET_IGNORE_OUTGOING,
    bool
);

pub fn open_socket(name: &str) -> io::Result<L2Socket> {
    let interface = Interface::new(name)?;
    // Protocol zero keeps the queue empty until all receive options are in place
    let socket = L2Socket::new()?;
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    socket.set_nonblocking(true)?;
    setsockopt(&socket, IgnoreOutgoing, &true)?;
    setsockopt(&socket, PacketAuxdata, &true)?;
    setsockopt(&socket, ReceiveTimestamp, &true)?;
    // rscap passes the protocol straight through to sockaddr_ll
    let protocol = u16::try_from(libc::ETH_P_ALL)
        .map_err(io::Error::other)?
        .to_be();
    socket.bind(interface, L2Protocol::Other(protocol))?;
    Ok(socket)
}

pub fn link_type(hardware: u16) -> io::Result<LinkType> {
    match hardware {
        libc::ARPHRD_ETHER | libc::ARPHRD_LOOPBACK => Ok(LinkType::Ethernet),
        libc::ARPHRD_IEEE80211 => Ok(LinkType::Ieee80211),
        libc::ARPHRD_IEEE80211_RADIOTAP => Ok(LinkType::Ieee80211Radiotap),
        _ => Err(io::Error::other(format!(
            "unsupported live capture hardware type {hardware}"
        ))),
    }
}

pub struct Scratch {
    bytes: Vec<u8>,
    control: Vec<u8>,
}

impl Scratch {
    pub fn new() -> Self {
        Self {
            bytes: vec![0; MAX_FRAME_LENGTH],
            control: nix::cmsg_space!(libc::timeval, libc::tpacket_auxdata),
        }
    }

    pub fn receive(
        &mut self,
        socket: &L2Socket,
        identity: LiveInterfaceIdentity,
        layout: LinkType,
    ) -> io::Result<Option<CapturedFrame>> {
        let mut buffers = [IoSliceMut::new(&mut self.bytes)];
        // MSG_TRUNC requests the full datagram length even when only a prefix fits
        let message = match recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut buffers,
            Some(&mut self.control),
            MsgFlags::MSG_TRUNC | MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(message) => message,
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let address = message
            .address
            .as_ref()
            .ok_or_else(|| io::Error::other("missing packet address"))?;
        if crate::interface::packet_binding(address)? != (identity.ifindex(), identity.datalink()) {
            return Err(io::Error::other(
                "packet source differs from bound interface",
            ));
        }
        if address
            .as_link_addr()
            .is_some_and(|link| link.pkttype() == libc::PACKET_OUTGOING)
        {
            return Ok(None);
        }
        let mut timestamp = None;
        let mut vlan = None;
        // cmsgs rejects MSG_CTRUNC before any partial record is interpreted
        for control in message.cmsgs()? {
            match control {
                ControlMessageOwned::ScmTimestamp(time) if timestamp.is_none() => {
                    timestamp = Some(time);
                }
                ControlMessageOwned::Unknown(item)
                    if item.cmsg_header.cmsg_level == libc::SOL_PACKET
                        && item.cmsg_header.cmsg_type == libc::PACKET_AUXDATA
                        && vlan.is_none() =>
                {
                    vlan = Some(decode_vlan(&item.data_bytes)?);
                }
                _ => return Err(io::Error::other("unexpected or duplicate capture metadata")),
            }
        }
        let time = timestamp.ok_or_else(|| io::Error::other("missing packet timestamp"))?;
        let tag = vlan.ok_or_else(|| io::Error::other("missing packet auxiliary data"))?;
        let length = message.bytes;
        let (captured, original) = restore(&mut self.bytes, length, layout, tag)?;
        let bytes = self
            .bytes
            .get(..captured)
            .ok_or_else(|| io::Error::other("invalid capture length"))?;
        crate::packet::capture_with_link_type(
            identity.source(),
            layout,
            bytes,
            u32::try_from(captured).map_err(io::Error::other)?,
            original,
            time.tv_sec(),
            time.tv_usec(),
        )
        .map(Some)
    }
}

fn decode_vlan(data: &[u8]) -> io::Result<Option<[u8; 4]>> {
    // tpacket_auxdata has native-endian status and two trailing 16-bit VLAN fields
    let ([flags, _, _, _, vlan], []) = data.as_chunks::<4>() else {
        return Err(io::Error::other("invalid packet auxiliary length"));
    };
    let status = u32::from_ne_bytes(*flags);
    let [tci_first, tci_second, tpid_first, tpid_second] = *vlan;
    let has_tpid = status & libc::TP_STATUS_VLAN_TPID_VALID != 0;
    if status & libc::TP_STATUS_VLAN_VALID == 0 {
        if has_tpid {
            return Err(io::Error::other("VLAN protocol without VLAN tag"));
        }
        return Ok(None);
    }
    let tpid = if has_tpid {
        u16::from_ne_bytes([tpid_first, tpid_second])
    } else {
        0x8100
    };
    let [high, low] = tpid.to_be_bytes();
    let [tci_high, tci_low] = u16::from_ne_bytes([tci_first, tci_second]).to_be_bytes();
    Ok(Some([high, low, tci_high, tci_low]))
}

fn restore(
    bytes: &mut [u8],
    length: usize,
    layout: LinkType,
    tag: Option<[u8; 4]>,
) -> io::Result<(usize, u32)> {
    let mut original = u32::try_from(length).map_err(io::Error::other)?;
    let mut captured = length.min(bytes.len());
    if let Some(tag) = tag {
        if layout != LinkType::Ethernet || captured < 14 || bytes.len() < 16 {
            return Err(io::Error::other(
                "VLAN metadata requires an Ethernet header",
            ));
        }
        original = original
            .checked_add(4)
            .ok_or_else(|| io::Error::other("VLAN length overflow"))?;
        // Preserve any inline inner tag and discard only the suffix beyond snaplen
        captured = (captured + 4).min(bytes.len());
        bytes.copy_within(12..captured - 4, 16);
        bytes
            .get_mut(12..16)
            .ok_or_else(|| io::Error::other("short VLAN header"))?
            .copy_from_slice(&tag);
    }
    Ok((captured, original))
}
