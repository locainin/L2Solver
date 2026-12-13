// The process owns one socket and one immutable binding for its entire lifetime
use l2_live::LiveInterfaceIdentity;
use nix::sys::socket::{MsgFlags, recv, send};
use rustix::event::{PollFd, PollFlags, poll};
use std::{
    io,
    os::fd::{AsFd, AsRawFd},
    time::Duration,
};

pub const OPEN: u8 = 1;
pub const IDENTITY: u8 = 2;
pub const STATS: u8 = 3;
pub const NEXT: u8 = 4;
pub const CLOSE: u8 = 5;
pub const FRAME: u8 = 6;
pub const EMPTY: u8 = 7;
pub const LIMIT: u8 = 8;
pub const DEADLINE: u8 = 9;
pub const FAILED: u8 = 10;
pub const WAIT: u8 = 11;

// Allow a full snaplen plus fixed metadata without truncating the evidence
const PREFIX: &[u8] = b"L2C\x01";
pub const HEADER_LEN: usize = PREFIX.len() + size_of::<u64>() + 1;
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_RECORD: usize = HEADER_LEN + 16 + l2_capture::MAX_FRAME_LENGTH;

pub fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid capture helper record")
}

pub fn identity(id: LiveInterfaceIdentity) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(40);
    for value in [
        id.namespace_device(),
        id.namespace_inode(),
        id.interface_device(),
        id.interface_inode(),
    ] {
        bytes.extend(value.to_be_bytes());
    }
    bytes.extend(id.ifindex().to_be_bytes());
    bytes.extend(id.datalink().to_be_bytes());
    bytes
}

pub fn take<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk().ok_or_else(invalid)?;
    *input = rest;
    Ok(*bytes)
}

pub fn write(fd: &impl AsFd, sequence: u64, tag: u8, data: &[u8]) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(HEADER_LEN + data.len());
    bytes.extend(PREFIX);
    bytes.extend(sequence.to_be_bytes());
    bytes.push(tag);
    bytes.extend(data);
    if bytes.len() > MAX_RECORD
        || send(
            fd.as_fd().as_raw_fd(),
            &bytes,
            MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
        )? != bytes.len()
    {
        return Err(invalid());
    }
    Ok(())
}

pub fn read<'a>(
    fd: &impl AsFd,
    sequence: u64,
    buffer: &'a mut [u8],
    timeout: Duration,
) -> io::Result<(u8, &'a [u8])> {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let wait = timeout.try_into().map_err(io::Error::other)?;
    if poll(&mut fds, Some(&wait))? == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    // MSG_TRUNC reports the true record size even when the buffer is too small
    let size = recv(
        fd.as_fd().as_raw_fd(),
        buffer,
        MsgFlags::MSG_TRUNC | MsgFlags::MSG_DONTWAIT,
    )?;
    if size == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let mut data = buffer
        .get(..size)
        .and_then(|b| b.strip_prefix(PREFIX))
        .ok_or_else(invalid)?;
    if u64::from_be_bytes(take(&mut data)?) != sequence {
        return Err(invalid());
    }
    let [tag] = take(&mut data)?;
    Ok((tag, data))
}
