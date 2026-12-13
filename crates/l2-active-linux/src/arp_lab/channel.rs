//! Authenticated records on the inherited local lab channel

use std::{
    io,
    os::fd::{AsFd, AsRawFd},
    time::Instant,
};

use nix::{errno::Errno, sys::socket::MsgFlags};

pub(super) use crate::channel::{
    ReceivedMessage as Message, receive_message, send_record, seqpacket_pair as pair,
};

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

#[cfg(test)]
#[path = "../../tests/arp_lab/channel.rs"]
mod tests;
