//! Authenticated records on the inherited local lab channel

use std::{
    io::{self, IoSliceMut},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    sys::socket::{
        AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockType, UnixCredentials, recvmsg,
        send, setsockopt, socketpair, sockopt::PassCred,
    },
};

const POLL_INTERVAL: Duration = Duration::from_millis(20);

pub(super) struct Message {
    pub(super) record: Vec<u8>,
    pub(super) credentials: UnixCredentials,
}

pub(super) fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (left, right) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
    )?;
    setsockopt(&left, PassCred, &true)?;
    setsockopt(&right, PassCred, &true)?;
    Ok((left, right))
}

pub(super) fn send_record<Fd: AsFd>(
    socket: &Fd,
    record: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    if record.is_empty() || record.len() > crate::wire::MAX_RECORD {
        return Err(crate::wire::invalid_record());
    }
    loop {
        crate::deadline::ensure_before(deadline)?;
        match send(
            socket.as_fd().as_raw_fd(),
            record,
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
        ) {
            Ok(count) if count == record.len() => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial lab record",
                ));
            }
            Err(Errno::EINTR) => {}
            Err(Errno::EAGAIN) => wait(socket, PollFlags::POLLOUT, deadline)?,
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) fn receive_parent<Fd: AsFd>(socket: &Fd, deadline: Instant) -> io::Result<Vec<u8>> {
    let message = receive_message(socket, deadline)?;
    if message.credentials.pid() != 0
        || message.credentials.uid() != 0
        || message.credentials.gid() != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ARP lab authorization did not come from its ancestor",
        ));
    }
    Ok(message.record)
}

pub(super) fn reject_queued<Fd: AsFd>(socket: &Fd) -> io::Result<()> {
    let mut byte = [0];
    match nix::sys::socket::recv(
        socket.as_fd().as_raw_fd(),
        &mut byte,
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK,
    ) {
        Err(Errno::EAGAIN) => Ok(()),
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "ARP lab launcher closed before authorization",
        )),
        Ok(_) => Err(crate::wire::invalid_record()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn receive_message<Fd: AsFd>(socket: &Fd, deadline: Instant) -> io::Result<Message> {
    loop {
        crate::deadline::ensure_before(deadline)?;
        let mut bytes = crate::buffer::zeroed(crate::wire::MAX_RECORD)?;
        let mut payload = [IoSliceMut::new(&mut bytes)];
        let mut ancillary = nix::cmsg_space!(nix::libc::ucred, [std::os::fd::RawFd; 4]);
        match recvmsg::<()>(
            socket.as_fd().as_raw_fd(),
            &mut payload,
            Some(&mut ancillary),
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_TRUNC | MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Ok(message) => {
                let count = message.bytes;
                let invalid_flags = message
                    .flags
                    .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC);
                let mut credentials = None;
                let mut extra = false;
                for control in message.cmsgs().map_err(io::Error::other)? {
                    match control {
                        ControlMessageOwned::ScmCredentials(found) if credentials.is_none() => {
                            credentials = Some(found);
                        }
                        ControlMessageOwned::ScmRights(descriptors) => {
                            extra = true;
                            for descriptor in descriptors {
                                nix::unistd::close(descriptor).map_err(io::Error::other)?;
                            }
                        }
                        _ => extra = true,
                    }
                }
                if count == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "ARP lab channel closed",
                    ));
                }
                if invalid_flags || extra || count > bytes.len() || credentials.is_none() {
                    return Err(crate::wire::invalid_record());
                }
                bytes.truncate(count);
                return Ok(Message {
                    record: bytes,
                    credentials: credentials.ok_or_else(crate::wire::invalid_record)?,
                });
            }
            Err(Errno::EINTR) => {}
            Err(Errno::EAGAIN) => wait(socket, PollFlags::POLLIN, deadline)?,
            Err(error) => return Err(error.into()),
        }
    }
}

fn wait<Fd: AsFd>(socket: &Fd, event: PollFlags, deadline: Instant) -> io::Result<()> {
    crate::deadline::ensure_before(deadline)?;
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .min(POLL_INTERVAL);
    let millis = u16::try_from(remaining.as_millis().max(1)).map_err(io::Error::other)?;
    let mut descriptors = [PollFd::new(socket.as_fd(), event)];
    match poll(&mut descriptors, millis) {
        Ok(_) | Err(Errno::EINTR) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
#[path = "../../tests/arp_lab/channel.rs"]
mod tests;
