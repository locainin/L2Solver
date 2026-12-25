use super::wire;
use l2_capture::CapturedFrame;
use l2_helper::process_security::{
    close_inherited_fds, restrict_worker_process, verify_parent_peer,
};
use l2_live::{LiveInterfaceIdentity, LiveLink, StopReason};
use rustix::thread::CapabilitySet;
use std::{
    io,
    os::fd::AsFd,
    task::Poll,
    time::{Duration, Instant},
};

enum Response {
    Empty(u8),
    Identity([u8; 40]),
    Stats([u8; 12]),
    Frame(CapturedFrame),
}

fn open(mut data: &[u8]) -> io::Result<(LiveLink, Instant)> {
    let packets = u32::from_be_bytes(wire::take(&mut data)?);
    let duration = Duration::from_nanos(u64::from_be_bytes(wire::take(&mut data)?));
    let name = str::from_utf8(data).map_err(|_| wire::invalid())?;
    let link = LiveLink::open_with_limits(name, packets, duration)?;
    // Allow a bounded window for reading final counters and acknowledging shutdown
    Ok((link, Instant::now() + duration + Duration::from_secs(10)))
}

fn next(link: &mut LiveLink) -> io::Result<Response> {
    match link.try_recv()? {
        Poll::Pending => Ok(Response::Empty(wire::EMPTY)),
        Poll::Ready(None) => match link.stop_reason().ok_or_else(wire::invalid)? {
            StopReason::PacketLimit => Ok(Response::Empty(wire::LIMIT)),
            StopReason::Deadline => Ok(Response::Empty(wire::DEADLINE)),
        },
        Poll::Ready(Some(frame)) => Ok(Response::Frame(frame)),
    }
}

fn respond(link: &mut LiveLink, tag: u8) -> io::Result<Response> {
    match tag {
        wire::NEXT => next(link),
        wire::WAIT => {
            // Keep the sleep in the helper so the frontend never holds a capture descriptor
            let result = next(link)?;
            if !matches!(result, Response::Empty(wire::EMPTY)) {
                return Ok(result);
            }
            link.wait_for_packet()?;
            next(link)
        }
        wire::IDENTITY => Ok(Response::Identity(wire::identity(
            link.interface_identity()?,
        ))),
        wire::STATS => {
            let stats = link.statistics()?;
            let [r0, r1, r2, r3] = stats.received().to_be_bytes();
            let [c0, c1, c2, c3] = stats.capture_dropped().to_be_bytes();
            let [i0, i1, i2, i3] = stats.interface_dropped().to_be_bytes();
            Ok(Response::Stats([
                r0, r1, r2, r3, c0, c1, c2, c3, i0, i1, i2, i3,
            ]))
        }
        _ => Err(wire::invalid()),
    }
}

fn write_response(socket: &impl AsFd, sequence: u64, response: &Response) -> io::Result<()> {
    match response {
        Response::Empty(tag) => wire::write(socket, sequence, *tag, &[]),
        Response::Identity(bytes) => wire::write(socket, sequence, wire::IDENTITY, bytes),
        Response::Stats(bytes) => wire::write(socket, sequence, wire::STATS, bytes),
        Response::Frame(frame) => {
            let metadata = frame.metadata();
            let ticks = metadata.timestamp().ok_or_else(wire::invalid)?.ticks();
            let captured = u32::try_from(frame.captured_len()).map_err(io::Error::other)?;
            let [t0, t1, t2, t3, t4, t5, t6, t7] = ticks.to_be_bytes();
            let [o0, o1, o2, o3] = metadata.original_len().to_be_bytes();
            let [c0, c1, c2, c3] = captured.to_be_bytes();
            let header = [
                t0, t1, t2, t3, t4, t5, t6, t7, o0, o1, o2, o3, c0, c1, c2, c3,
            ];
            wire::write_two(socket, sequence, wire::FRAME, &header, frame.bytes())
        }
    }
}

fn finish_open<T>(
    socket: &impl AsFd,
    opened: io::Result<(T, Instant)>,
    identity: impl FnOnce(&T) -> io::Result<LiveInterfaceIdentity>,
) -> io::Result<(T, Instant)> {
    // Send FAILED on both open() and interface_identity() errors instead of exiting with silent EOF
    let (link, end, resolved) = opened
        .and_then(|(link, end)| {
            let resolved = identity(&link)?;
            Ok((link, end, resolved))
        })
        .inspect_err(|error| {
            let _ = wire::write(socket, 0, wire::FAILED, error.to_string().as_bytes());
        })?;
    wire::write(socket, 0, wire::OPEN, &wire::identity(resolved))?;
    Ok((link, end))
}

fn start(socket: &io::Stdin) -> io::Result<(LiveLink, Instant)> {
    let mut input = [0; 40];
    let (wire::OPEN, data) = wire::read(socket, 0, &mut input, wire::REPLY_TIMEOUT)? else {
        return Err(wire::invalid());
    };
    // Drop privilege on every open outcome before sending any response
    let opened = open(data);
    restrict_worker_process(CapabilitySet::empty())?;
    verify_parent_peer(socket, true, true)?;
    finish_open(socket, opened, LiveLink::interface_identity)
}

pub fn run() -> io::Result<()> {
    let socket = io::stdin();
    restrict_worker_process(CapabilitySet::NET_RAW)?;
    verify_parent_peer(&socket, true, true)?;
    close_inherited_fds()?;
    let (mut link, end) = start(&socket)?;
    let mut input = [0; wire::HEADER_LEN];
    for sequence in 1..=u64::MAX {
        let remaining = end
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        let (tag, []) = wire::read(&socket, sequence, &mut input, remaining)? else {
            return Err(wire::invalid());
        };
        if tag == wire::CLOSE {
            drop(link);
            return wire::write(&socket, sequence, tag, &[]);
        }
        match respond(&mut link, tag) {
            Ok(response) => write_response(&socket, sequence, &response)?,
            Err(error) => {
                wire::write(
                    &socket,
                    sequence,
                    wire::FAILED,
                    error.to_string().as_bytes(),
                )?;
                return Err(error);
            }
        }
    }
    Err(wire::invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};

    #[test]
    fn finish_open_sends_failed_when_interface_identity_fails() -> io::Result<()> {
        let (worker, client) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )?;
        let result = finish_open(&worker, Ok(((), Instant::now())), |()| {
            Err(io::Error::other("identity drifted before reply"))
        });
        assert!(result.is_err());
        let mut buffer = [0; 128];
        let (tag, reason) = wire::read(&client, 0, &mut buffer, Duration::from_secs(1))?;
        assert_eq!(tag, wire::FAILED);
        assert_eq!(reason, b"identity drifted before reply");
        Ok(())
    }
}
