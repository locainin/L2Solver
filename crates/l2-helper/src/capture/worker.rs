use super::wire;
use l2_helper::process_security::{
    close_inherited_fds, restrict_worker_process, verify_parent_peer,
};
use l2_live::{LiveLink, StopReason};
use rustix::thread::CapabilitySet;
use std::{
    io,
    task::Poll,
    time::{Duration, Instant},
};

fn open(mut data: &[u8]) -> io::Result<(LiveLink, Instant)> {
    let packets = u32::from_be_bytes(wire::take(&mut data)?);
    let duration = Duration::from_nanos(u64::from_be_bytes(wire::take(&mut data)?));
    let name = str::from_utf8(data).map_err(|_| wire::invalid())?;
    let link = LiveLink::open_with_limits(name, packets, duration)?;
    // Allow a bounded window for reading final counters and acknowledging shutdown
    Ok((link, Instant::now() + duration + Duration::from_secs(10)))
}

fn next(link: &mut LiveLink) -> io::Result<(u8, Vec<u8>)> {
    match link.try_recv()? {
        Poll::Pending => Ok((wire::EMPTY, Vec::new())),
        Poll::Ready(None) => match link.stop_reason().ok_or_else(wire::invalid)? {
            StopReason::PacketLimit => Ok((wire::LIMIT, Vec::new())),
            StopReason::Deadline => Ok((wire::DEADLINE, Vec::new())),
        },
        Poll::Ready(Some(frame)) => {
            let metadata = frame.metadata();
            let mut data = Vec::with_capacity(frame.captured_len() + 16);
            data.extend(
                metadata
                    .timestamp()
                    .ok_or_else(wire::invalid)?
                    .ticks()
                    .to_be_bytes(),
            );
            data.extend(metadata.original_len().to_be_bytes());
            data.extend(
                u32::try_from(frame.captured_len())
                    .map_err(io::Error::other)?
                    .to_be_bytes(),
            );
            data.extend(frame.bytes());
            Ok((wire::FRAME, data))
        }
    }
}

fn respond(link: &mut LiveLink, tag: u8) -> io::Result<(u8, Vec<u8>)> {
    match tag {
        wire::NEXT => next(link),
        wire::WAIT => {
            // Keep the sleep in the helper so the frontend never holds a capture descriptor
            let result = next(link)?;
            if result.0 != wire::EMPTY {
                return Ok(result);
            }
            link.wait_for_packet()?;
            next(link)
        }
        wire::IDENTITY => Ok((tag, wire::identity(link.interface_identity()?))),
        wire::STATS => {
            let stats = link.statistics()?;
            let mut data = Vec::with_capacity(12);
            data.extend(stats.received().to_be_bytes());
            data.extend(stats.capture_dropped().to_be_bytes());
            data.extend(stats.interface_dropped().to_be_bytes());
            Ok((tag, data))
        }
        _ => Err(wire::invalid()),
    }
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
    let (link, end) = opened.inspect_err(|error| {
        let _ = wire::write(socket, 0, wire::FAILED, error.to_string().as_bytes());
    })?;
    wire::write(
        socket,
        0,
        wire::OPEN,
        &wire::identity(link.interface_identity()?),
    )?;
    Ok((link, end))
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
            Ok((kind, body)) => wire::write(&socket, sequence, kind, &body)?,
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
