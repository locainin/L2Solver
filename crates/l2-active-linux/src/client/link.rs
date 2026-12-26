//! Helper process lifecycle, IPC exchange, `ActiveLink` implementation, and drop cleanup

use std::{
    io,
    os::fd::OwnedFd,
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use l2_active::{ActiveLink, PreSendUsage, ReceiveEvent};
use l2_capture::LinuxInterfaceIdentity;
use nix::{fcntl::OFlag, poll::PollFlags, unistd::pipe2};

use crate::{
    InterfaceInfo, InterfaceSelector,
    channel::{Channel, Peer},
    intent::{Intent, IntentKind},
    packet::errno,
    wire::{self, Reader},
};

use super::codec::{decode_receive_reply, expect_ok, expect_open, open_record};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_RESERVE: Duration = Duration::from_secs(2);
const RECEIVE_SLICE: Duration = Duration::from_millis(40);

/// One explicitly admitted operation executed by the active helper
///
/// The host must not ignore `SIGCHLD` or set `SA_NOCLDWAIT`, and no other
/// waiter may reap helper children. Keep this policy while helpers or their
/// asynchronous cleanup are active. The ignored-signal case is checked at
/// launch; other violations cannot be detected reliably
pub struct HelperLink {
    pub(super) channel: Channel,
    pub(super) control: Option<OwnedFd>,
    pub(super) child: Option<Child>,
    pub(super) lease: Option<crate::reaper::Lease>,
    pub(super) intent: Intent,
    pub(super) identity: LinuxInterfaceIdentity,
    pub(super) deadline: Instant,
    pub(super) send_confirmations: u8,
    pub(super) poisoned: bool,
    pub(super) signalled: bool,
}

impl std::fmt::Debug for HelperLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HelperLink")
            .field("identity", &self.identity)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl HelperLink {
    pub(super) fn open_operation(
        executable: &Path,
        selector: &InterfaceSelector,
        expected: &InterfaceInfo,
        intent: io::Result<Intent>,
        requested_deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<Self> {
        let intent = intent?;
        if cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        let encoded_deadline =
            crate::deadline::encode_deadline(requested_deadline, intent.limits().timeout())?;
        let admitted_deadline = crate::deadline::decode_deadline(encoded_deadline)?;
        if expected.name() != selector.name() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface snapshot does not match the selection",
            ));
        }
        let lease = crate::reaper::reserve()?;
        let uid = nix::unistd::getuid().as_raw();
        let (mut channel, child_channel) = Channel::pair(Peer { pid: 0, uid })?;
        let (control_read, control_write) =
            pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).map_err(errno)?;
        let child = helper_command(executable)
            .stdin(Stdio::from(child_channel))
            .stdout(Stdio::from(control_read))
            .stderr(Stdio::null())
            .spawn()?;
        channel.set_peer(Peer {
            pid: child.id(),
            uid,
        });
        let mut link = Self {
            channel,
            control: Some(control_write),
            child: Some(child),
            lease: Some(lease),
            intent,
            identity: expected.identity(),
            deadline: admitted_deadline,
            send_confirmations: 0,
            poisoned: false,
            signalled: false,
        };
        let request = open_record(selector, expected, &link.intent, encoded_deadline)?;
        let startup_deadline = admitted_deadline.min(Instant::now() + STARTUP_TIMEOUT);
        let response = link.exchange(&request, startup_deadline, Some(cancelled))?;
        link.deadline = expect_open(
            &response,
            link.intent.tag(),
            link.intent.profile(),
            link.intent.frame(),
            encoded_deadline,
            link.deadline,
        )?;
        if cancelled.load(Ordering::Acquire) {
            link.cancel();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        Ok(link)
    }

    /// Return the admitted deadline shared by startup and protocol collection
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Close the worker's packet socket and wait for successful process exit
    ///
    /// # Errors
    /// Returns an error when closure or worker termination cannot be confirmed
    pub fn close(mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other(
                "helper closure was not confirmed after a channel failure",
            ));
        }
        let deadline = Instant::now() + RESPONSE_RESERVE;
        self.channel.send(&[wire::CLOSE], deadline)?;
        let response = self.channel.receive(deadline)?;
        expect_ok(&response)?;
        drop(self.control.take());
        loop {
            let Some(child) = self.child.as_mut() else {
                return Err(io::Error::other("helper process is missing"));
            };
            if let Some(status) = child.try_wait()? {
                self.child.take();
                if status.success() {
                    return Ok(());
                }
                return Err(io::Error::other("active helper exited unsuccessfully"));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "helper termination was not confirmed",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn cancel(&mut self) {
        if !self.signalled {
            if let Some(control) = &self.control {
                let _ignored = nix::unistd::write(control, b"c");
            }
            self.signalled = true;
        }
    }

    pub(super) fn exchange(
        &mut self,
        request: &[u8],
        deadline: Instant,
        cancelled: Option<&AtomicBool>,
    ) -> io::Result<Vec<u8>> {
        self.exchange_with(request, deadline, cancelled, crate::buffer::copy)
    }

    fn exchange_with<T>(
        &mut self,
        request: &[u8],
        deadline: Instant,
        cancelled: Option<&AtomicBool>,
        parse: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "active helper channel is unusable",
            ));
        }
        if cancelled.is_some_and(|token| token.load(Ordering::Acquire)) {
            self.cancel();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        if let Err(error) = self.channel.send(request, deadline) {
            self.poisoned = true;
            return Err(error);
        }
        let mut parse = Some(parse);
        loop {
            if cancelled.is_some_and(|token| token.load(Ordering::Acquire)) {
                self.cancel();
                if request.first() == Some(&wire::OPEN) {
                    self.poisoned = true;
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "operation cancelled",
                    ));
                }
            }
            match self.channel.try_receive_with(deadline, |record| {
                // parse is only invoked once when a record arrives
                let Some(handler) = parse.take() else {
                    return Err(wire::invalid_record());
                };
                handler(record)
            }) {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {}
                Err(error) => {
                    // Only poison or cancel on transport errors; valid worker wire::ERROR replies
                    // have already consumed `parse` and keep the channel consistent
                    if parse.is_some() {
                        if error.kind() == io::ErrorKind::TimedOut {
                            self.cancel();
                        }
                        self.poisoned = true;
                    }
                    return Err(error);
                }
            }
            if let Err(error) = self.channel.wait(PollFlags::POLLIN, deadline) {
                self.cancel();
                self.poisoned = true;
                return Err(error);
            }
        }
    }
    fn query<T>(
        &mut self,
        opcode: u8,
        expected_reply: u8,
        parse: impl FnOnce(&mut Reader<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.exchange_with(
            &[opcode],
            Instant::now() + RESPONSE_RESERVE,
            None,
            |response| {
                let mut reader = Reader::new(response);
                match reader.u8()? {
                    wire::ERROR => Err(wire::read_error(&mut reader)?),
                    tag if tag == expected_reply => {
                        let value = parse(&mut reader)?;
                        reader.finish()?;
                        Ok(value)
                    }
                    _ => Err(wire::invalid_record()),
                }
            },
        )
    }
}

pub(super) fn helper_command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    // Terminal signals reach the frontend; cancellation reaches the helper by pipe
    command.env_clear().process_group(0);
    command
}

pub(super) fn receive_deadline(deadline: Instant) -> io::Result<Option<u64>> {
    match crate::deadline::encode_deadline(deadline, RECEIVE_SLICE) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(None),
        Err(error) => Err(error),
    }
}

impl ActiveLink for HelperLink {
    fn interface(&self) -> LinuxInterfaceIdentity {
        self.identity
    }

    fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
        self.query(wire::PRE_SEND, wire::USAGE, |reader| match reader.u8()? {
            0 => Ok(None),
            1 => Ok(Some(PreSendUsage::new(reader.u32()?, reader.u64()?))),
            _ => Err(wire::invalid_record()),
        })
    }

    fn send(&mut self, frame: &[u8], deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
        if self.intent.is_listen() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame differs from the admitted request",
            ));
        }
        let attempt = if self.intent.expected_frame(self.send_confirmations) == Some(frame) {
            self.send_confirmations
        } else if matches!(
            self.intent.kind(),
            IntentKind::Extended(crate::intent::ExtendedIntentKind::RaGuard { .. })
        ) && self.send_confirmations == 1
            && self.intent.expected_frame(2) == Some(frame)
        {
            2
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame differs from the admitted request",
            ));
        };
        let deadline = deadline.min(self.deadline);
        // The worker consumes authorization before entering the kernel. Carry
        // the caller's confirmed index so a failed kernel send cannot make a
        // retry silently advance to the next frame in a typed sequence.
        let encoded = crate::deadline::encode_deadline(deadline, l2_active::MAX_TIMEOUT)?;
        let [d0, d1, d2, d3, d4, d5, d6, d7] = encoded.to_be_bytes();
        let request = [wire::SEND, attempt, d0, d1, d2, d3, d4, d5, d6, d7];
        // Match DirectLink::send_attempt: permit mandatory cleanup frames even after cancellation
        let effective_cancelled = if self
            .intent
            .is_mandatory_cleanup_attempt(self.send_confirmations, attempt)
        {
            None
        } else {
            Some(cancelled)
        };
        self.exchange_with(
            &request,
            deadline + RESPONSE_RESERVE,
            effective_cancelled,
            expect_ok,
        )?;
        // Preserve every worker-confirmed send even after the operation deadline
        self.send_confirmations = attempt.saturating_add(1);
        Ok(())
    }

    fn receive(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
        max_bytes: usize,
    ) -> io::Result<ReceiveEvent> {
        if max_bytes == 0 || max_bytes > l2_capture::MAX_FRAME_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid capture byte allowance",
            ));
        }
        let max_bytes_u32 = u32::try_from(max_bytes).map_err(io::Error::other)?;
        let [m0, m1, m2, m3] = max_bytes_u32.to_be_bytes();
        loop {
            if cancelled.load(Ordering::Acquire) {
                self.cancel();
                return Ok(ReceiveEvent::Cancelled);
            }
            if let Some(status) =
                crate::direct::deadline_status(Instant::now(), deadline, self.deadline)
            {
                return Ok(status);
            }
            let effective = deadline.min(self.deadline);
            let Some(encoded) = receive_deadline(effective)? else {
                return Ok(if self.deadline < deadline {
                    ReceiveEvent::BackendTimedOut
                } else {
                    ReceiveEvent::TimedOut
                });
            };
            let [d0, d1, d2, d3, d4, d5, d6, d7] = encoded.to_be_bytes();
            let request = [
                wire::RECEIVE,
                d0,
                d1,
                d2,
                d3,
                d4,
                d5,
                d6,
                d7,
                m0,
                m1,
                m2,
                m3,
            ];
            let identity = self.identity;
            let backend_deadline = self.deadline;
            let event = self.exchange_with(
                &request,
                effective + RESPONSE_RESERVE,
                Some(cancelled),
                |response| {
                    decode_receive_reply(
                        response,
                        Instant::now(),
                        deadline,
                        backend_deadline,
                        identity,
                        max_bytes,
                    )
                },
            )?;
            if let Some(event) = event {
                return Ok(event);
            }
        }
    }

    fn capture_loss(&mut self) -> io::Result<Option<u64>> {
        self.query(wire::LOSS, wire::STATS, |reader| match reader.u8()? {
            0 => Ok(None),
            1 => Ok(Some(reader.u64()?)),
            _ => Err(wire::invalid_record()),
        })
    }

    fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
        self.query(wire::BACKLOG, wire::BACKLOG_RESULT, |reader| {
            match reader.u8()? {
                0 => Ok(None),
                1 => Ok(Some(false)),
                2 => Ok(Some(true)),
                _ => Err(wire::invalid_record()),
            }
        })
    }
}

impl Drop for HelperLink {
    fn drop(&mut self) {
        self.cancel();
        if let Some(mut child) = self.child.take() {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Err(error) if error.raw_os_error() == Some(nix::libc::ECHILD) => {
                    // The PID may be reused, so retain the handle without probing it again
                    if let Some(lease) = self.lease.take() {
                        crate::reaper::retain_unwaitable(child, lease);
                    }
                    return;
                }
                _ => {
                    #[cfg(not(test))]
                    let _ignored = child.kill();
                    #[cfg(test)]
                    let _ignored = super::tests::kill_during_drop(&mut child);
                }
            }
            // A single bounded reaper keeps the slot until exit is observed
            if let Some(lease) = self.lease.take() {
                crate::reaper::submit(child, lease);
            }
        }
    }
}
