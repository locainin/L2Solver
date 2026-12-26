//! Pinned raw packet socket lifecycle, send authorization, and scoped receive loop

use std::{
    io,
    os::fd::AsRawFd,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use l2_active::{PreSendUsage, ReceiveEvent};
use l2_capture::{CaptureMetadata, LinuxInterfaceIdentity};
use nix::{
    poll::PollFlags,
    sys::socket::{SockaddrStorage, getsockname, setsockopt},
};
use rscap::{
    Interface,
    linux::{addr::L2Protocol, l2::L2Socket},
};

use crate::{
    InterfaceSelector, VlanInfo,
    intent::{Intent, IntentKind},
    netlink,
    packet::{self, PacketAuxdata},
    pin::{self, PinnedInterface},
    vlan::VlanPin,
};

use super::admission::verify_admission;
use super::io::{SendRetryResult, deadline_status, post_read_result, send_with_retry, wait_socket};

const DRAIN_PACKET_LIMIT: usize = 64;
const DRAIN_BYTE_LIMIT: u64 = 1_048_576;
const IDLE_REVALIDATE_INTERVAL: Duration = Duration::from_millis(100);

// This type is reachable only from the fixed-operation worker
pub struct DirectLink {
    selector: InterfaceSelector,
    pub(super) pinned: PinnedInterface,
    vlan: Option<VlanPin>,
    netlink: netlink::RouteClient,
    last_validated: Option<Instant>,
    pub(super) socket: L2Socket,
    pub(super) intent: Intent,
    deadline: Instant,
    deadline_bound: u64,
    sent: bool,
    pub(super) send_attempts: u8,
    last_send: Option<Instant>,
    pub(super) pre_send: PreSendUsage,
    received_packets: u32,
    received_bytes: u64,
    pub(super) drops: u64,
    scratch: packet::FrameScratch,
}

impl DirectLink {
    pub fn request_frame(&self) -> &[u8] {
        self.intent.frame()
    }

    pub fn next_request_frame(&self, attempt: u8) -> io::Result<&[u8]> {
        if attempt != self.send_attempts {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "send attempt is out of sequence",
            ));
        }
        self.intent.expected_frame(attempt).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "send authorization is exhausted",
            )
        })
    }

    pub fn send_attempt(
        &mut self,
        attempt: u8,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        let frame_attempt = self.admitted_attempt(attempt)?;
        // Once a state-mutating stimulus was accepted, permit the mandatory cleanup frame even
        // after worker cancellation while continuing to reject any further stimulus frame
        let never_cancelled = AtomicBool::new(false);
        let effective_cancelled = if self
            .intent
            .is_mandatory_cleanup_attempt(self.send_attempts, frame_attempt)
        {
            &never_cancelled
        } else {
            cancelled
        };
        self.send_admitted(frame_attempt, deadline, effective_cancelled)
    }

    fn admitted_attempt(&self, attempt: u8) -> io::Result<u8> {
        if attempt == self.send_attempts {
            let _frame = self.next_request_frame(attempt)?;
            return Ok(attempt);
        }
        // Allow RaGuard cancellation after frame 0 to skip directly to the final withdrawal frame
        if matches!(
            self.intent.kind(),
            IntentKind::Extended(crate::intent::ExtendedIntentKind::RaGuard { .. })
        ) && self.send_attempts == 1
            && attempt == 2
        {
            let _frame = self.intent.expected_frame(2).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "send authorization is exhausted",
                )
            })?;
            return Ok(2);
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "send attempt does not match the admitted sequence",
        ))
    }

    fn send_admitted(
        &mut self,
        attempt: u8,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        self.check_time(deadline, cancelled)?;
        if self.send_attempts == 0 {
            self.drain(deadline, cancelled)?;
        }
        if let Some(last_send) = self.last_send
            && last_send.elapsed() < self.intent.minimum_send_interval()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "minimum interval between admitted sends has not elapsed",
            ));
        }
        let deadline = deadline.min(self.deadline);
        // Refresh mutable properties against the original retained scope
        let current = pin::snapshot_with_pin_and_client(
            &mut self.netlink,
            &self.selector,
            &self.pinned,
            self.vlan.as_ref(),
            deadline,
            cancelled,
        )?;
        verify_admission(&self.intent, &current, &self.selector, deadline, cancelled)?;
        self.revalidate(deadline, cancelled)?;
        self.check_time(deadline, cancelled)?;
        let frame = self.intent.expected_frame(attempt).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "send authorization is exhausted",
            )
        })?;
        // Retry transient EINTR / WouldBlock without burning send_attempts; consume
        // authorization once the send completes or hits a non-transient kernel error
        let socket = &self.socket;
        match send_with_retry(
            deadline,
            cancelled,
            || socket.send(frame),
            |limit| wait_socket(socket, PollFlags::POLLOUT, limit),
        ) {
            SendRetryResult::Transient(error) => Err(error),
            SendRetryResult::Terminal(error) => {
                self.send_attempts = attempt.saturating_add(1);
                self.last_send = Some(Instant::now());
                Err(error)
            }
            SendRetryResult::Sent(sent) => {
                self.send_attempts = attempt.saturating_add(1);
                self.last_send = Some(Instant::now());
                if sent != frame.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "packet socket accepted a partial frame",
                    ));
                }
                self.sent = true;
                Ok(())
            }
        }
    }

    pub const fn request_tag(&self) -> u8 {
        self.intent.tag()
    }

    pub fn request_profile(&self) -> u16 {
        self.intent.profile()
    }

    pub fn deadline_elapsed(&self) -> bool {
        Instant::now() >= self.deadline
    }

    pub(crate) const fn deadline_bound(&self) -> u64 {
        self.deadline_bound
    }

    pub fn open(
        selector: &InterfaceSelector,
        expected: LinuxInterfaceIdentity,
        expected_vlan: Option<VlanInfo>,
        intent: Intent,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<Self> {
        netlink::check_control(deadline, cancelled)?;
        // Admit the one typed operation before requesting a raw packet socket
        let pinned = PinnedInterface::open(selector)?;
        let mut netlink = netlink::RouteClient::new(crate::vlan::MAX_REPLY_BYTES)?;
        let (info, vlan) = pin::discover_with_pin_and_client(
            &mut netlink,
            selector,
            &pinned,
            deadline,
            cancelled,
        )?;
        if pinned.identity != expected {
            return Err(io::Error::other(
                "selected interface changed during admission",
            ));
        }
        if info.vlan() != expected_vlan {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                crate::VlanScopeChanged,
            ));
        }
        verify_admission(&intent, &info, selector, deadline, cancelled)?;
        // Carrier is a volatile sysfs property, not a reliable InterfaceInfo flag
        if matches!(intent.kind(), IntentKind::StpGuardProbe) && !pinned.is_running()? {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "STP guard assessment requires an interface with active carrier",
            ));
        }
        netlink::check_control(deadline, cancelled)?;
        let socket = L2Socket::new()?;
        // Protocol zero receives nothing until the locked profile is installed
        crate::filter::attach(&socket, &intent)?;
        rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
        socket.set_nonblocking(true)?;
        setsockopt(&socket, PacketAuxdata, &true).map_err(packet::errno)?;
        // rscap passes this field through unchanged while Linux requires network byte order
        let all_protocols = u16::try_from(nix::libc::ETH_P_ALL)
            .map_err(io::Error::other)?
            .to_be();
        socket.bind(
            Interface::new(selector.name())?,
            L2Protocol::Other(all_protocols),
        )?;
        let unicast = intent.unicast_memberships();
        let socket = crate::listen::join_plan(
            socket,
            pinned.identity.ifindex(),
            intent.membership(),
            &unicast,
        )?;
        // Keep a conservative monotonic bound for the client and expired requests
        let deadline_bound = crate::deadline::encode_deadline(deadline, l2_active::MAX_TIMEOUT)?;
        let mut link = Self {
            selector: selector.clone(),
            pinned,
            vlan,
            netlink,
            last_validated: None,
            socket,
            intent,
            deadline,
            deadline_bound,
            sent: false,
            send_attempts: 0,
            last_send: None,
            pre_send: PreSendUsage::new(0, 0),
            received_packets: 0,
            received_bytes: 0,
            drops: 0,
            scratch: packet::FrameScratch::new()?,
        };
        link.revalidate(deadline, cancelled)?;
        Ok(link)
    }

    pub fn receive_with<T>(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
        max_bytes: usize,
        on_frame: impl FnOnce(&[u8], CaptureMetadata) -> io::Result<T>,
        on_event: impl FnOnce(ReceiveEvent) -> T,
    ) -> io::Result<T> {
        // The one-client DHCP server is the only active intent whose typed state
        // machine begins with an inbound request before authorizing its first send
        let receive_first = matches!(self.intent.kind(), IntentKind::DhcpRogueServer { .. });
        if (!self.sent && !self.intent.is_listen() && !receive_first) || max_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive requires an admitted operation and nonzero byte limit",
            ));
        }
        let limits = self.intent.limits();
        if self.received_packets >= limits.max_received_packets()
            || self.received_bytes >= limits.max_received_bytes()
        {
            return Err(io::Error::other("receive budget exhausted"));
        }
        let remaining = usize::try_from(limits.max_received_bytes() - self.received_bytes)
            .unwrap_or(usize::MAX);
        let max_bytes = max_bytes.min(remaining).min(l2_capture::MAX_FRAME_LENGTH);
        loop {
            if let Some(status) = self.terminal_status(deadline, cancelled) {
                return Ok(on_event(status));
            }
            if self
                .last_validated
                .is_none_or(|checked| checked.elapsed() >= IDLE_REVALIDATE_INTERVAL)
                && let Some(status) = self.receive_status(deadline, cancelled)?
            {
                return Ok(on_event(status));
            }
            match packet::read_frame_into_scratch(
                &self.socket,
                self.pinned.identity,
                max_bytes,
                &mut self.scratch,
                |length| {
                    self.received_packets += 1;
                    self.received_bytes += u64::try_from(length).map_err(io::Error::other)?;
                    Ok(())
                },
            ) {
                Ok((captured_len, metadata)) => {
                    // A consumed frame must be checked against the operation deadline,
                    // not the shorter idle polling slice
                    let validation = self.revalidate(self.deadline, cancelled);
                    if let Some(status) = post_read_result(validation, self.deadline)? {
                        return Ok(on_event(status));
                    }
                    return on_frame(self.scratch.bytes(captured_len)?, metadata);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait_socket(&self.socket, PollFlags::POLLIN, deadline.min(self.deadline))?;
                }
                Err(error) if error.raw_os_error() == Some(nix::libc::ENETDOWN) => {
                    return Ok(on_event(ReceiveEvent::InterfaceDown));
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn revalidate(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        pin::revalidate_scope_with_client(
            &mut self.netlink,
            &self.selector,
            &self.pinned,
            self.vlan.as_ref(),
            deadline,
            cancelled,
        )?;
        let address: SockaddrStorage =
            getsockname(self.socket.as_raw_fd()).map_err(packet::errno)?;
        let index = address
            .as_link_addr()
            .and_then(|value| u32::try_from(value.ifindex()).ok());
        if index != Some(self.pinned.identity.ifindex()) {
            return Err(io::Error::other(
                "packet socket is bound to a different interface",
            ));
        }
        self.last_validated = Some(Instant::now());
        Ok(())
    }

    fn check_time(&self, deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
        if cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        if Instant::now() >= deadline.min(self.deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "operation deadline elapsed",
            ));
        }
        Ok(())
    }

    fn receive_status(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<Option<ReceiveEvent>> {
        if let Some(status) = self.terminal_status(deadline, cancelled) {
            return Ok(Some(status));
        }
        if let Err(error) = self.revalidate(deadline.min(self.deadline), cancelled) {
            if error.raw_os_error() == Some(nix::libc::ENETDOWN) {
                return Ok(Some(ReceiveEvent::InterfaceDown));
            }
            if matches!(error.get_ref(), Some(source) if source.is::<crate::VlanScopeChanged>()) {
                return Err(error);
            }
            if cancelled.load(Ordering::Acquire) {
                return Ok(Some(ReceiveEvent::Cancelled));
            }
            if error.kind() == io::ErrorKind::TimedOut
                && let Some(status) = deadline_status(Instant::now(), deadline, self.deadline)
            {
                return Ok(Some(status));
            }
            return Err(error);
        }
        if !self.pinned.is_up()? {
            return Ok(Some(ReceiveEvent::InterfaceDown));
        }
        if matches!(self.intent.kind(), IntentKind::StpGuardProbe) && !self.pinned.is_running()? {
            return Ok(Some(ReceiveEvent::InterfaceDown));
        }
        Ok(self.terminal_status(deadline, cancelled))
    }

    fn terminal_status(&self, deadline: Instant, cancelled: &AtomicBool) -> Option<ReceiveEvent> {
        if cancelled.load(Ordering::Acquire) {
            return Some(ReceiveEvent::Cancelled);
        }
        deadline_status(Instant::now(), deadline, self.deadline)
    }

    fn drain(&mut self, deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
        for _ in 0..DRAIN_PACKET_LIMIT {
            self.check_time(deadline, cancelled)?;
            let limits = self.intent.limits();
            if self.received_packets >= limits.max_received_packets()
                || self.received_bytes >= limits.max_received_bytes()
                || self.pre_send.bytes() >= DRAIN_BYTE_LIMIT
            {
                return Err(io::Error::other(
                    "pre-send capture drain exhausted its budget",
                ));
            }
            let remaining = (limits.max_received_bytes() - self.received_bytes)
                .min(DRAIN_BYTE_LIMIT - self.pre_send.bytes())
                .min(l2_capture::MAX_FRAME_LENGTH as u64);
            let max_bytes = usize::try_from(remaining).map_err(io::Error::other)?;
            match packet::read_frame_into_scratch(
                &self.socket,
                self.pinned.identity,
                max_bytes,
                &mut self.scratch,
                |length| {
                    let bytes = u64::try_from(length).map_err(io::Error::other)?;
                    self.received_packets += 1;
                    self.received_bytes += bytes;
                    self.pre_send = PreSendUsage::new(
                        self.pre_send.packets() + 1,
                        self.pre_send.bytes() + bytes,
                    );
                    Ok(())
                },
            ) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other(
            "pre-send capture drain exceeded its packet limit",
        ))
    }
}
