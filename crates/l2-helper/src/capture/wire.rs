// The process owns one socket and one immutable binding for its entire lifetime
use l2_live::LiveInterfaceIdentity;
use nix::sys::socket::{MsgFlags, recv, sendmsg};
use rustix::event::{PollFd, PollFlags, poll};
use std::{
    io::{self, IoSlice},
    os::fd::{AsFd, AsRawFd},
    time::{Duration, Instant},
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
const PREFIX: &[u8; 4] = b"L2C\x01";
pub const HEADER_LEN: usize = PREFIX.len() + size_of::<u64>() + 1;
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_RECORD: usize = HEADER_LEN + 16 + l2_capture::MAX_FRAME_LENGTH;

pub fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid capture helper record")
}

pub const fn identity(id: LiveInterfaceIdentity) -> [u8; 40] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = id.namespace_device().to_be_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = id.namespace_inode().to_be_bytes();
    let [c0, c1, c2, c3, c4, c5, c6, c7] = id.interface_device().to_be_bytes();
    let [d0, d1, d2, d3, d4, d5, d6, d7] = id.interface_inode().to_be_bytes();
    let [e0, e1, e2, e3] = id.ifindex().to_be_bytes();
    let [f0, f1, f2, f3] = id.datalink().to_be_bytes();
    [
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3, c4, c5, c6,
        c7, d0, d1, d2, d3, d4, d5, d6, d7, e0, e1, e2, e3, f0, f1, f2, f3,
    ]
}

pub fn take<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk().ok_or_else(invalid)?;
    *input = rest;
    Ok(*bytes)
}

const fn header(sequence: u64, tag: u8) -> [u8; HEADER_LEN] {
    let [p0, p1, p2, p3] = *PREFIX;
    let [s0, s1, s2, s3, s4, s5, s6, s7] = sequence.to_be_bytes();
    [p0, p1, p2, p3, s0, s1, s2, s3, s4, s5, s6, s7, tag]
}

fn retry_nix_eintr<T>(mut op: impl FnMut() -> nix::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(nix::errno::Errno::EINTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

fn poll_until(
    timeout: Duration,
    mut now: impl FnMut() -> Instant,
    mut poll_once: impl FnMut(Duration) -> Result<usize, rustix::io::Errno>,
) -> io::Result<()> {
    let start = now();
    let deadline = start.checked_add(timeout);
    let mut remaining = timeout;
    loop {
        match poll_once(remaining) {
            Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
            Ok(_) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {
                if timeout.is_zero() {
                    remaining = Duration::ZERO;
                    continue;
                }
                let current = now();
                remaining = deadline.map_or(timeout, |end| end.saturating_duration_since(current));
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn send_iov(fd: &impl AsFd, iov: &[IoSlice<'_>], total: usize) -> io::Result<()> {
    if total > MAX_RECORD {
        return Err(invalid());
    }
    let raw = fd.as_fd().as_raw_fd();
    let flags = MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT;
    let sent = retry_nix_eintr(|| sendmsg::<()>(raw, iov, &[], flags, None))?;
    if sent != total {
        return Err(invalid());
    }
    Ok(())
}

pub fn write(fd: &impl AsFd, sequence: u64, tag: u8, data: &[u8]) -> io::Result<()> {
    let hdr = header(sequence, tag);
    let total = HEADER_LEN.checked_add(data.len()).ok_or_else(invalid)?;
    if data.is_empty() {
        send_iov(fd, &[IoSlice::new(&hdr)], total)
    } else {
        send_iov(fd, &[IoSlice::new(&hdr), IoSlice::new(data)], total)
    }
}

pub fn write_two(
    fd: &impl AsFd,
    sequence: u64,
    tag: u8,
    first: &[u8],
    second: &[u8],
) -> io::Result<()> {
    let hdr = header(sequence, tag);
    let total = HEADER_LEN
        .checked_add(first.len())
        .and_then(|len| len.checked_add(second.len()))
        .ok_or_else(invalid)?;
    // Scatter-gather avoids copying frame payloads into a temporary heap buffer
    send_iov(
        fd,
        &[
            IoSlice::new(&hdr),
            IoSlice::new(first),
            IoSlice::new(second),
        ],
        total,
    )
}

pub fn read<'a>(
    fd: &impl AsFd,
    sequence: u64,
    buffer: &'a mut [u8],
    timeout: Duration,
) -> io::Result<(u8, &'a [u8])> {
    poll_until(timeout, Instant::now, |remaining| {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        let wait = remaining.try_into().map_err(|_| rustix::io::Errno::INVAL)?;
        poll(&mut fds, Some(&wait))
    })?;
    // MSG_TRUNC reports the true record size even when the buffer is too small
    let raw = fd.as_fd().as_raw_fd();
    let size = retry_nix_eintr(|| recv(raw, buffer, MsgFlags::MSG_TRUNC | MsgFlags::MSG_DONTWAIT))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eintr_helpers_retry_and_bound_poll_deadline() -> io::Result<()> {
        let mut attempts = 0_u32;
        let value = retry_nix_eintr(|| {
            attempts += 1;
            if attempts < 3 {
                Err(nix::errno::Errno::EINTR)
            } else {
                Ok(42_usize)
            }
        })?;
        assert_eq!(value, 42);
        assert_eq!(attempts, 3);

        let error = retry_nix_eintr(|| -> nix::Result<()> { Err(nix::errno::Errno::EPIPE) });
        assert_eq!(
            error.err().and_then(|err| err.raw_os_error()),
            Some(nix::libc::EPIPE)
        );

        // Poll retries EINTR with shrinking remaining durations until ready
        let start = Instant::now();
        let ticks = [
            start,
            start + Duration::from_millis(30),
            start + Duration::from_millis(70),
        ];
        let mut tick_index = 0_usize;
        let mut observed_waits = Vec::new();
        poll_until(
            Duration::from_millis(100),
            || {
                let current = ticks
                    .get(tick_index)
                    .copied()
                    .unwrap_or(start + Duration::from_millis(100));
                tick_index += 1;
                current
            },
            |remaining| {
                observed_waits.push(remaining);
                if observed_waits.len() < 3 {
                    Err(rustix::io::Errno::INTR)
                } else {
                    Ok(1)
                }
            },
        )?;
        assert_eq!(
            observed_waits,
            vec![
                Duration::from_millis(100),
                Duration::from_millis(70),
                Duration::from_millis(30),
            ]
        );

        // Once the deadline elapses during EINTR, polling fails with TimedOut instead of looping
        let mut expired_calls = 0_u32;
        let timed_out = poll_until(
            Duration::from_millis(50),
            || {
                expired_calls += 1;
                if expired_calls == 1 {
                    start
                } else {
                    start + Duration::from_millis(50)
                }
            },
            |_| Err(rustix::io::Errno::INTR),
        );
        assert_eq!(
            timed_out.err().map(|err| err.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        Ok(())
    }
}
