mod wire;

use crate::process_security::pin_trusted_executable as pin_executable;
use l2_capture::{CapturedFrame, LinkType};
use l2_live::{LiveInterfaceIdentity, LiveStatistics, StopReason};
use nix::sys::socket::{AddressFamily, Shutdown, SockFlag, SockType, shutdown, socketpair};
use std::{
    io,
    os::fd::{AsRawFd, OwnedFd},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    task::Poll,
    time::{Duration, Instant},
};

/// A separate handle can interrupt a blocked request without acquiring the client lock
#[derive(Clone)]
pub struct CaptureCancellation(Arc<OwnedFd>);

impl CaptureCancellation {
    /// Permanently close both directions of this private session
    pub fn cancel(&self) {
        let _ = shutdown(self.0.as_raw_fd(), Shutdown::Both);
    }
}

struct Session {
    child: Child,
    socket: CaptureCancellation,
    sequence: u64,
    buffer: Vec<u8>,
}

impl Session {
    fn launch() -> io::Result<Self> {
        let mut path = std::env::current_exe()?;
        let test_binary = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.rsplit_once('-'))
            .is_some_and(|(_, hash)| {
                hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
        path.pop();
        // Cargo puts integration test executables one directory below binary targets
        if test_binary && path.ends_with("deps") {
            path.pop();
        }
        path.push("l2-capture-helper");
        let (client, worker) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )?;
        let executable = pin_executable(&path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot open {}: {error}", path.display()),
            )
        })?;
        let child = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()))
            .env_clear()
            .stdin(Stdio::from(worker))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("cannot launch {}: {error}", path.display()),
                )
            })?;
        Ok(Self {
            child,
            socket: CaptureCancellation(Arc::new(client)),
            sequence: 0,
            buffer: vec![0; wire::MAX_RECORD],
        })
    }

    fn request<T>(
        &mut self,
        tag: u8,
        data: &[u8],
        decode: impl FnOnce(u8, &[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        self.request_two(tag, data, &[], decode)
    }

    fn request_two<T>(
        &mut self,
        tag: u8,
        first: &[u8],
        second: &[u8],
        decode: impl FnOnce(u8, &[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        let sequence = self.sequence;
        self.sequence = sequence.checked_add(1).ok_or_else(wire::invalid)?;
        let fd = &*self.socket.0;
        let write_result = if second.is_empty() {
            wire::write(fd, sequence, tag, first)
        } else {
            wire::write_two(fd, sequence, tag, first, second)
        };
        let result = write_result
            .and_then(|()| wire::read(fd, sequence, &mut self.buffer, wire::REPLY_TIMEOUT))
            .and_then(|(kind, bytes)| {
                if kind == wire::FAILED {
                    let reason = str::from_utf8(bytes).map_err(|_| wire::invalid())?;
                    return Err(io::Error::other(format!("capture helper: {reason}")));
                }
                decode(kind, bytes)
            });
        // Never reuse an endpoint after a timeout, stale sequence or malformed reply
        if result.is_err() {
            self.abort();
        }
        result
    }

    fn abort(&mut self) {
        self.socket.cancel();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.abort();
    }
}

/// One supervised receive-only session with no packet descriptor in the frontend
///
/// Linux ties the helper lifetime to the launching thread. Keep that thread alive
/// until shutdown. Final counters remain available for ten seconds past the deadline
pub struct CaptureClient {
    session: Mutex<Session>,
    identity: LiveInterfaceIdentity,
    layout: LinkType,
    remaining: u32,
    stop: Option<StopReason>,
}

impl CaptureClient {
    /// Open a capture with the default live duration
    ///
    /// # Errors
    /// Returns a launch, binding or capture error
    pub fn open(interface: &str, packets: u32) -> io::Result<Self> {
        Self::open_with_limits(interface, packets, l2_live::DEFAULT_CAPTURE_DURATION)
    }

    /// Start a fresh helper and verify its binding against the local namespace
    ///
    /// # Errors
    /// Returns an error if startup, validation or privilege reduction failed
    pub fn open_with_limits(interface: &str, packets: u32, duration: Duration) -> io::Result<Self> {
        // Reject out-of-range limits locally before spawning a privileged helper process
        l2_live::validate_capture_limits(packets, duration)?;
        if interface.len() >= nix::libc::IFNAMSIZ {
            return Err(io::Error::other("unknown capture interface"));
        }
        let duration_nanos = u64::try_from(duration.as_nanos()).map_err(io::Error::other)?;
        let [p0, p1, p2, p3] = packets.to_be_bytes();
        let [d0, d1, d2, d3, d4, d5, d6, d7] = duration_nanos.to_be_bytes();
        let limits = [p0, p1, p2, p3, d0, d1, d2, d3, d4, d5, d6, d7];
        let mut session = Session::launch()?;
        let (identity, layout) =
            session.request_two(wire::OPEN, &limits, interface.as_bytes(), |tag, bytes| {
                let identity = LiveInterfaceIdentity::resolve(interface)?;
                let layout = LinkType::from_raw(
                    u16::try_from(identity.datalink()).map_err(|_| wire::invalid())?,
                );
                if tag != wire::OPEN || bytes != wire::identity(identity).as_slice() {
                    return Err(wire::invalid());
                }
                Ok((identity, layout))
            })?;
        Ok(Self {
            session: Mutex::new(session),
            identity,
            layout,
            remaining: packets,
            stop: None,
        })
    }

    fn session(&self) -> io::Result<std::sync::MutexGuard<'_, Session>> {
        self.session
            .lock()
            .map_err(|_| io::Error::other("capture session interrupted"))
    }

    /// Obtain a handle for interrupting a pending receive
    ///
    /// # Errors
    /// Returns an error for an interrupted session
    pub fn cancellation(&self) -> io::Result<CaptureCancellation> {
        Ok(self.session()?.socket.clone())
    }

    /// Return the activated data-link layout
    #[must_use]
    pub const fn link_type(&self) -> LinkType {
        self.layout
    }

    /// Return the reason reported at normal EOF
    #[must_use]
    pub const fn stop_reason(&self) -> Option<StopReason> {
        self.stop
    }

    /// Revalidate the held interface in the helper
    ///
    /// # Errors
    /// Returns an error on transport failure or identity drift
    pub fn interface_identity(&self) -> io::Result<LiveInterfaceIdentity> {
        self.session()?.request(wire::IDENTITY, &[], |tag, bytes| {
            if tag != wire::IDENTITY || bytes != wire::identity(self.identity).as_slice() {
                return Err(wire::invalid());
            }
            Ok(self.identity)
        })
    }

    /// Read cumulative live counters
    ///
    /// # Errors
    /// Returns an error on transport or kernel statistics failure
    pub fn statistics(&mut self) -> io::Result<LiveStatistics> {
        self.session()?.request(wire::STATS, &[], |tag, mut bytes| {
            if tag != wire::STATS || bytes.len() != 12 {
                return Err(wire::invalid());
            }
            Ok(LiveStatistics::from_counters(
                u32::from_be_bytes(wire::take(&mut bytes)?),
                u32::from_be_bytes(wire::take(&mut bytes)?),
                u32::from_be_bytes(wire::take(&mut bytes)?),
            ))
        })
    }

    /// Make one bounded IPC exchange without waiting for packet readiness
    ///
    /// # Errors
    /// Returns an error on capture, framing or validation failure
    pub fn try_recv(&mut self) -> io::Result<Poll<Option<CapturedFrame>>> {
        self.receive(wire::NEXT)
    }

    fn receive(&mut self, request: u8) -> io::Result<Poll<Option<CapturedFrame>>> {
        if self.stop.is_some() {
            return Ok(Poll::Ready(None));
        }
        let (result, stop) = self.session()?.request(request, &[], |tag, bytes| {
            match (tag, bytes, self.remaining) {
                (wire::LIMIT, [], 0) => Ok((Poll::Ready(None), Some(StopReason::PacketLimit))),
                (_, _, 0) => Err(wire::invalid()),
                (wire::DEADLINE, [], _) => Ok((Poll::Ready(None), Some(StopReason::Deadline))),
                (wire::EMPTY, [], _) => Ok((Poll::Pending, None)),
                (wire::FRAME, _, _) => Ok((
                    Poll::Ready(Some(decode_frame(self.identity, self.layout, bytes)?)),
                    None,
                )),
                _ => Err(wire::invalid()),
            }
        })?;
        if matches!(result, Poll::Ready(Some(_))) {
            self.remaining -= 1;
        }
        self.stop = stop;
        Ok(result)
    }

    /// Close the link and reap the helper, forcing termination on failure
    ///
    /// # Errors
    /// Returns an error if the helper failed to acknowledge close or exit successfully
    pub fn shutdown(&mut self) -> io::Result<()> {
        let session = self
            .session
            .get_mut()
            .map_err(|_| io::Error::other("capture session interrupted"))?;
        session.request(wire::CLOSE, &[], |tag, data| {
            if tag != wire::CLOSE || !data.is_empty() {
                return Err(wire::invalid());
            }
            Ok(())
        })?;
        let end = Instant::now() + Duration::from_secs(1);
        match wait_for_exit(&mut session.child, end, Instant::now)? {
            Some(status) if status.success() => Ok(()),
            Some(status) => Err(io::Error::other(status.to_string())),
            None => {
                session.abort();
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }
}

fn wait_for_exit(
    child: &mut Child,
    end: Instant,
    now: impl Fn() -> Instant,
) -> io::Result<Option<std::process::ExitStatus>> {
    // At the deadline the caller takes over termination, even if a status is ready
    while now() < end {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(None)
}

fn decode_frame(
    identity: LiveInterfaceIdentity,
    layout: LinkType,
    mut data: &[u8],
) -> io::Result<CapturedFrame> {
    let ticks = u64::from_be_bytes(wire::take(&mut data)?);
    let original = u32::from_be_bytes(wire::take(&mut data)?);
    let captured = u32::from_be_bytes(wire::take(&mut data)?);
    l2_live::capture_with_link_type(
        identity.source(),
        layout,
        data,
        captured,
        original,
        i64::try_from(ticks / 1_000_000).map_err(io::Error::other)?,
        i64::try_from(ticks % 1_000_000).map_err(io::Error::other)?,
    )
}

impl l2_io::LinkIo for CaptureClient {
    type Error = io::Error;
    fn recv(&mut self) -> io::Result<Option<CapturedFrame>> {
        loop {
            if let Poll::Ready(frame) = self.receive(wire::WAIT)? {
                return Ok(frame);
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/capture/internal.rs"]
mod tests;
