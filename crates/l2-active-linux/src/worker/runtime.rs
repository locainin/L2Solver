//! Worker startup, capability drop, IPC command loop, and cancellation monitor

use std::{
    io,
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use l2_active::{ActiveLink, ReceiveEvent};
use l2_capture::{CaptureMetadata, Direction};
use nix::{
    poll::{PollFd, PollFlags, PollTimeout, poll},
    unistd::dup,
};

use crate::{
    InterfaceSelector,
    channel::{Channel, Peer},
    direct::DirectLink,
    packet::errno,
    wire::{self, Reader, Writer},
};

use super::decode::decode_open_intent;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const CLEANUP_RESERVE: Duration = Duration::from_secs(2);

/// Run the inherited, credential-checked one-operation worker protocol
///
/// This entry point is for the separately installed helper binary
///
/// # Errors
/// Returns an error if the inherited channel, request, or operation fails
pub fn run_helper() -> io::Result<()> {
    let fd = dup(io::stdin().as_fd()).map_err(errno)?;
    let control = dup(io::stdout().as_fd()).map_err(errno)?;
    let peer = l2_helper::process_security::verify_parent_peer(&fd, false, false)?;
    let channel = Channel::from_owned(
        fd,
        Peer {
            pid: peer.pid,
            uid: peer.uid,
        },
    )?;
    let startup_deadline = Instant::now() + STARTUP_TIMEOUT;
    if let Err(error) = crate::privileges::restrict_startup() {
        channel.send(&wire::error_record(&error), startup_deadline)?;
        return Err(error);
    }
    // Start cancellation monitoring before OPEN admission; the monitor thread drops
    // its own capabilities immediately so it never retains CAP_NET_RAW
    let cancelled = Arc::new(AtomicBool::new(false));
    if let Err(error) = start_cancellation_monitor(control, Arc::clone(&cancelled)) {
        channel.send(&wire::error_record(&error), startup_deadline)?;
        return Err(error);
    }
    let request = channel.receive(startup_deadline)?;
    let opened = open_request(&request, &cancelled).and_then(|opened| {
        // The already-bound socket remains usable after dropping raw authority
        crate::privileges::drop_all()?;
        Ok(opened)
    });
    let (mut link, deadline) = match opened {
        Ok(value) => value,
        Err(error) => {
            channel.send(&wire::error_record(&error), startup_deadline)?;
            return Err(error);
        }
    };
    let operation_deadline = deadline + CLEANUP_RESERVE;
    let frame = link.request_frame();
    let mut opened = Writer::with_capacity(wire::OK, frame.len() + 14)?;
    opened.u8(link.request_tag());
    opened.u16(link.request_profile());
    opened.u16(u16::try_from(frame.len()).map_err(io::Error::other)?);
    opened.bytes(frame);
    opened.u64(link.deadline_bound());
    channel.send(&opened.finish(), startup_deadline)?;
    loop {
        let request = channel.receive(operation_deadline)?;
        let mut reader = Reader::new(&request);
        let opcode = reader.u8()?;
        if opcode == wire::CLOSE {
            reader.finish()?;
            // Release the raw socket before acknowledging a clean close
            drop(link);
            channel.send(&Writer::new(wire::OK).finish(), operation_deadline)?;
            return Ok(());
        }
        let response = match operation(opcode, reader, &mut link, &cancelled) {
            Ok(response) => response,
            Err(error) => wire::error_record(&error),
        };
        channel.send(&response, operation_deadline)?;
    }
}

pub(super) fn open_request(
    bytes: &[u8],
    cancelled: &AtomicBool,
) -> io::Result<(DirectLink, Instant)> {
    let mut reader = Reader::new(bytes);
    if reader.u8()? != wire::OPEN || reader.u8()? != wire::VERSION {
        return Err(wire::invalid_record());
    }
    let kind = reader.u8()?;
    let name = std::str::from_utf8(reader.u8_slice()?).map_err(|_| wire::invalid_record())?;
    let selector = InterfaceSelector::new(name)?;
    let identity = wire::read_identity(&mut reader)?;
    let vlan = wire::read_vlan(&mut reader, identity)?;
    let mac = reader.mac()?;
    let profile = reader.u16()?;
    let (intent, requested) = decode_open_intent(&mut reader, kind, profile, mac)?;
    reader.finish()?;
    let deadline = requested.min(Instant::now() + intent.limits().timeout());
    let link = DirectLink::open(&selector, identity, vlan, intent, deadline, cancelled)?;
    Ok((link, deadline))
}

pub(super) fn operation(
    opcode: u8,
    mut reader: Reader<'_>,
    link: &mut DirectLink,
    cancelled: &AtomicBool,
) -> io::Result<Vec<u8>> {
    match opcode {
        wire::SEND => {
            let attempt = reader.u8()?;
            let deadline = crate::deadline::decode_deadline(reader.u64()?)?;
            reader.finish()?;
            // Sequence intents authorize a distinct independently reconstructed
            // frame per send. The explicit index prevents a retry after a kernel
            // failure from advancing to a different authorized frame.
            link.send_attempt(attempt, deadline, cancelled)?;
            Ok(Writer::new(wire::OK).finish())
        }
        wire::RECEIVE => {
            let encoded_deadline = reader.u64()?;
            let max_bytes = usize::try_from(reader.u32()?).map_err(io::Error::other)?;
            reader.finish()?;
            let deadline = match crate::deadline::decode_deadline(encoded_deadline) {
                Ok(value) => value,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    // A slice known to end before the worker bound consumed no frame
                    let status =
                        if encoded_deadline > link.deadline_bound() && link.deadline_elapsed() {
                            wire::FINAL_TIMEOUT
                        } else {
                            wire::TIMEOUT
                        };
                    return Ok(Writer::new(status).finish());
                }
                Err(error) => return Err(error),
            };
            link.receive_with(
                deadline,
                cancelled,
                max_bytes,
                |bytes, metadata| encode_frame_parts(bytes, &metadata),
                |event| {
                    let opcode = match event {
                        ReceiveEvent::TimedOut => wire::TIMEOUT,
                        ReceiveEvent::BackendTimedOut => wire::FINAL_TIMEOUT,
                        ReceiveEvent::Cancelled => wire::CANCELLED,
                        ReceiveEvent::InterfaceDown => wire::DOWN,
                        ReceiveEvent::Frame(_) => wire::ERROR,
                    };
                    Writer::new(opcode).finish()
                },
            )
        }
        wire::PRE_SEND => {
            reader.finish()?;
            let mut writer = Writer::new(wire::USAGE);
            match link.pre_send_usage()? {
                Some(usage) => {
                    writer.u8(1);
                    writer.u32(usage.packets());
                    writer.u64(usage.bytes());
                }
                None => writer.u8(0),
            }
            Ok(writer.finish())
        }
        wire::BACKLOG => {
            reader.finish()?;
            let mut writer = Writer::new(wire::BACKLOG_RESULT);
            writer.u8(match link.capture_backlog()? {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            });
            Ok(writer.finish())
        }
        wire::LOSS => {
            reader.finish()?;
            let mut writer = Writer::new(wire::STATS);
            match link.capture_loss()? {
                Some(loss) => {
                    writer.u8(1);
                    writer.u64(loss);
                }
                None => writer.u8(0),
            }
            Ok(writer.finish())
        }
        _ => Err(wire::invalid_record()),
    }
}

fn encode_frame_parts(bytes: &[u8], metadata: &CaptureMetadata) -> io::Result<Vec<u8>> {
    let mut writer = Writer::with_capacity(wire::FRAME, bytes.len() + 16)?;
    writer.u8(u8::from(metadata.linux_interface().is_some()));
    writer.u8(match metadata.direction() {
        Direction::Inbound => 1,
        Direction::Outbound => 2,
        Direction::Unknown => 0,
    });
    match metadata.vlan() {
        Some(vlan) => {
            writer.u8(1);
            writer.u16(vlan.tpid);
            writer.u16(vlan.tci);
        }
        None => writer.u8(0),
    }
    writer.u32(metadata.original_len());
    writer.bytes(bytes);
    let record = writer.finish();
    if record.len() > wire::MAX_RECORD {
        return Err(wire::invalid_record());
    }
    Ok(record)
}

pub(super) fn start_cancellation_monitor(
    control: OwnedFd,
    cancelled: Arc<AtomicBool>,
) -> io::Result<()> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("l2-active-cancel".into())
        .spawn(move || {
            let dropped = crate::privileges::drop_all();
            let ok = dropped.is_ok();
            let _ignored = ready_tx.send(dropped);
            if !ok {
                return;
            }
            let mut descriptors = [PollFd::new(
                control.as_fd(),
                PollFlags::POLLIN | PollFlags::POLLHUP,
            )];
            // Block until the parent signals cancellation or closes the control pipe
            while poll(&mut descriptors, PollTimeout::NONE) == Err(nix::errno::Errno::EINTR) {}
            cancelled.store(true, Ordering::Release);
        })?;
    ready_rx
        .recv()
        .map_err(|_| io::Error::other("cancellation monitor failed during startup"))?
}
