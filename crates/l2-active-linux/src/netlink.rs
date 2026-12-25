//! One bounded kernel netlink request and validated single reply

use std::{
    io,
    os::fd::AsFd,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use crate::invalid_data;
use netlink_packet_core::{NLMSG_ERROR, NetlinkBuffer, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use nix::poll::{PollFd, PollFlags, poll};

const MAX_LOOKUP_TIME: Duration = Duration::from_secs(1);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
// Each one-shot request uses a fresh socket, so one sequence value is sufficient
const SEQUENCE: u32 = 1;

pub fn open_socket(protocol: isize) -> io::Result<(Socket, u32)> {
    let mut socket = Socket::new(protocol)?;
    socket.set_non_blocking(true)?;
    let port = socket.bind_auto()?.port_number();
    Ok((socket, port))
}

/// Persistent `NETLINK_ROUTE` socket and reusable reply buffer for repeated revalidation
pub struct RouteClient {
    socket: Socket,
    port: u32,
    next_sequence: u32,
    reply_scratch: Vec<u8>,
    // Recreate the socket before reuse if a prior exchange aborted after sending
    dirty: bool,
}

impl RouteClient {
    pub fn new(reply_limit: usize) -> io::Result<Self> {
        let (socket, port) = open_socket(NETLINK_ROUTE)?;
        Ok(Self {
            socket,
            port,
            next_sequence: 1,
            reply_scratch: crate::buffer::zeroed(reply_limit)?,
            dirty: false,
        })
    }

    pub fn exchange(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
        request: impl FnOnce(u32, u32) -> NetlinkMessage<RouteNetlinkMessage>,
    ) -> io::Result<&[u8]> {
        let ceiling = Instant::now()
            .checked_add(MAX_LOOKUP_TIME)
            .ok_or_else(|| io::Error::other("netlink deadline overflow"))?;
        let deadline = deadline.min(ceiling);
        check_control(deadline, cancelled)?;
        if self.dirty {
            let (socket, port) = open_socket(NETLINK_ROUTE)?;
            self.socket = socket;
            self.port = port;
            self.next_sequence = 1;
            self.dirty = false;
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        let packet = request(sequence, self.port);
        let mut bytes = [0; 128];
        let output = bytes
            .get_mut(..packet.buffer_len())
            .ok_or_else(|| io::Error::other("netlink request exceeds fixed buffer"))?;
        packet.serialize(output);
        self.dirty = true;
        send(&self.socket, output, deadline, cancelled)?;
        let length = receive_into(
            &self.socket,
            &mut self.reply_scratch,
            sequence,
            self.port,
            deadline,
            cancelled,
        )?;
        self.dirty = false;
        self.reply_scratch
            .get(..length)
            .ok_or_else(|| invalid_data("netlink reply exceeded fixed buffer"))
    }
}

pub fn exchange(
    deadline: Instant,
    cancelled: &AtomicBool,
    reply_limit: usize,
    request: impl FnOnce(u32, u32) -> NetlinkMessage<RouteNetlinkMessage>,
) -> io::Result<Vec<u8>> {
    let ceiling = Instant::now()
        .checked_add(MAX_LOOKUP_TIME)
        .ok_or_else(|| io::Error::other("netlink deadline overflow"))?;
    let deadline = deadline.min(ceiling);
    check_control(deadline, cancelled)?;
    let (socket, port) = open_socket(NETLINK_ROUTE)?;
    let packet = request(SEQUENCE, port);
    let mut bytes = [0; 128];
    let output = bytes
        .get_mut(..packet.buffer_len())
        .ok_or_else(|| io::Error::other("netlink request exceeds fixed buffer"))?;
    packet.serialize(output);
    send(&socket, output, deadline, cancelled)?;
    receive(&socket, reply_limit, SEQUENCE, port, deadline, cancelled)
}

pub fn receive(
    socket: &Socket,
    reply_limit: usize,
    sequence: u32,
    port: u32,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Vec<u8>> {
    // A fixed ceiling also detects datagrams larger than the receive buffer
    let mut reply = crate::buffer::zeroed(reply_limit)?;
    let length = receive_into(socket, &mut reply, sequence, port, deadline, cancelled)?;
    reply.truncate(length);
    Ok(reply)
}

fn receive_into(
    socket: &Socket,
    reply: &mut [u8],
    sequence: u32,
    port: u32,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<usize> {
    loop {
        check_control(deadline, cancelled)?;
        let mut view = &mut *reply;
        match socket.recv_from(&mut view, nix::libc::MSG_TRUNC) {
            Ok((length, peer)) => {
                check_control(deadline, cancelled)?;
                let payload = reply
                    .get(..length)
                    .ok_or_else(|| invalid_data("netlink reply exceeded fixed buffer"))?;
                // Accept only the matching reply from the kernel
                validate_reply(payload, peer, sequence, port)?;
                return Ok(length);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                wait(socket, PollFlags::POLLIN, deadline, cancelled)?;
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn validate_reply(bytes: &[u8], peer: SocketAddr, sequence: u32, port: u32) -> io::Result<()> {
    if peer != SocketAddr::new(0, 0) {
        return Err(invalid_data("netlink reply did not come from the kernel"));
    }
    let buffer = NetlinkBuffer::new_checked(bytes).map_err(invalid_data)?;
    if usize::try_from(buffer.length()).ok() != Some(bytes.len())
        || buffer.sequence_number() != sequence
        || buffer.port_number() != port
    {
        return Err(invalid_data(
            "netlink reply has an unexpected length, sequence, or port",
        ));
    }
    // Check NLMSG_ERROR before rejecting nonzero flags so NLM_F_CAPPED/NLM_F_ACK_TLVS preserve errno
    if buffer.message_type() == NLMSG_ERROR {
        let packet =
            NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes).map_err(invalid_data)?;
        let NetlinkPayload::Error(error) = packet.payload else {
            return Err(invalid_data("invalid netlink error reply"));
        };
        // Kernel errors use negative errno values, while zero is an ACK
        let code = error
            .code
            .and_then(|code| code.get().checked_neg())
            .filter(|code| *code > 0)
            .ok_or_else(|| invalid_data("invalid netlink error code"))?;
        return Err(io::Error::from_raw_os_error(code));
    }
    if buffer.flags() != 0 {
        return Err(invalid_data("netlink reply has unexpected flags"));
    }
    Ok(())
}

pub fn send(
    socket: &Socket,
    bytes: &[u8],
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    loop {
        check_control(deadline, cancelled)?;
        match socket.send_to(bytes, &SocketAddr::new(0, 0), 0) {
            Ok(length) if length == bytes.len() => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial netlink request",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                wait(socket, PollFlags::POLLOUT, deadline, cancelled)?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn wait(
    socket: &Socket,
    interest: PollFlags,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    check_control(deadline, cancelled)?;
    // Wake periodically so cancellation is observed during a quiet socket
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .min(POLL_INTERVAL);
    let milliseconds = u16::try_from(remaining.as_millis().max(1)).map_err(io::Error::other)?;
    let mut descriptors = [PollFd::new(socket.as_fd(), interest)];
    match poll(&mut descriptors, milliseconds) {
        Ok(_) | Err(nix::errno::Errno::EINTR) => {}
        Err(error) => return Err(io::Error::from(error)),
    }
    let events = descriptors
        .first()
        .and_then(PollFd::revents)
        .ok_or_else(|| io::Error::other("netlink socket readiness unavailable"))?;
    if events.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL) {
        return Err(io::Error::other(
            "netlink socket readiness reported an error",
        ));
    }
    Ok(())
}

pub fn check_control(deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
    if cancelled.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "netlink lookup cancelled",
        ));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "netlink lookup deadline elapsed",
        ));
    }
    Ok(())
}
