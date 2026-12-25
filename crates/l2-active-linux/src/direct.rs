use crate::{
    InterfaceInfo, InterfaceSelector, VlanInfo,
    intent::{Intent, IntentKind},
    netlink,
    packet::{self, PacketAuxdata},
    pin::{self, PinnedInterface},
    vlan::VlanPin,
};
use l2_active::{ActiveLink, PreSendUsage, ReceiveEvent};
use l2_capture::{CaptureMetadata, CapturedFrame, LinuxInterfaceIdentity};
use nix::{
    poll::{PollFd, PollFlags, poll},
    sys::socket::{SockaddrStorage, getsockname, setsockopt},
};
use rscap::{
    Interface,
    linux::{addr::L2Protocol, l2::L2Socket},
};
use std::{
    io,
    os::fd::{AsFd, AsRawFd},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const DRAIN_PACKET_LIMIT: usize = 64;
const DRAIN_BYTE_LIMIT: u64 = 1_048_576;
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const IDLE_REVALIDATE_INTERVAL: Duration = Duration::from_millis(100);
const FINAL_SCOPE_TIMEOUT: Duration = Duration::from_millis(500);

#[cfg(test)]
#[path = "../tests/receive/post_read.rs"]
mod post_read_tests;

#[cfg(test)]
#[path = "../tests/receive/deadline.rs"]
mod deadline_tests;

// This type is reachable only from the fixed-operation worker
pub struct DirectLink {
    selector: InterfaceSelector,
    pinned: PinnedInterface,
    vlan: Option<VlanPin>,
    netlink: netlink::RouteClient,
    last_validated: Option<Instant>,
    socket: L2Socket,
    intent: Intent,
    deadline: Instant,
    deadline_bound: u64,
    sent: bool,
    send_attempts: u8,
    last_send: Option<Instant>,
    pre_send: PreSendUsage,
    received_packets: u32,
    received_bytes: u64,
    drops: u64,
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

    fn revalidate(&mut self, deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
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

enum SendRetryResult {
    Sent(usize),
    Transient(io::Error),
    Terminal(io::Error),
}

fn send_with_retry(
    deadline: Instant,
    cancelled: &AtomicBool,
    mut try_send: impl FnMut() -> io::Result<usize>,
    mut wait_writable: impl FnMut(Instant) -> io::Result<()>,
) -> SendRetryResult {
    loop {
        if cancelled.load(Ordering::Acquire) {
            return SendRetryResult::Transient(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        if Instant::now() >= deadline {
            return SendRetryResult::Transient(io::Error::new(
                io::ErrorKind::TimedOut,
                "operation deadline elapsed",
            ));
        }
        match try_send() {
            Ok(sent) => return SendRetryResult::Sent(sent),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Err(wait_error) = wait_writable(deadline) {
                    return SendRetryResult::Transient(wait_error);
                }
            }
            Err(error) => return SendRetryResult::Terminal(error),
        }
    }
}

fn wait_socket(socket: &L2Socket, interest: PollFlags, deadline: Instant) -> io::Result<()> {
    let timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(POLL_INTERVAL);
    let millis = u16::try_from(timeout.as_millis().max(1)).unwrap_or(20);
    let mut descriptors = [PollFd::new(socket.as_fd(), interest)];
    match poll(&mut descriptors, millis) {
        Ok(_) | Err(nix::errno::Errno::EINTR) => Ok(()),
        Err(error) => Err(packet::errno(error)),
    }
}

impl ActiveLink for DirectLink {
    fn interface(&self) -> LinuxInterfaceIdentity {
        self.pinned.identity
    }

    fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
        Ok(Some(self.pre_send))
    }

    fn send(&mut self, frame: &[u8], deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
        if self.intent.is_listen() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame is not the admitted request",
            ));
        }
        let attempt = if self.intent.expected_frame(self.send_attempts) == Some(frame) {
            self.send_attempts
        } else if matches!(
            self.intent.kind(),
            IntentKind::Extended(crate::intent::ExtendedIntentKind::RaGuard { .. })
        ) && self.send_attempts == 1
            && self.intent.expected_frame(2) == Some(frame)
        {
            2
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame is not the admitted request",
            ));
        };
        self.send_attempt(attempt, deadline, cancelled)
    }

    fn receive(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
        max_bytes: usize,
    ) -> io::Result<ReceiveEvent> {
        self.receive_with(
            deadline,
            cancelled,
            max_bytes,
            |bytes, metadata| {
                let owned = crate::buffer::copy(bytes)?;
                CapturedFrame::new(owned, metadata)
                    .map(ReceiveEvent::Frame)
                    .map_err(crate::invalid_data)
            },
            |event| event,
        )
    }

    fn capture_loss(&mut self) -> io::Result<Option<u64>> {
        // PACKET_STATISTICS resets each read, so retain its cumulative total
        self.drops += u64::from(self.socket.packet_stats()?.dropped());
        Ok(Some(self.drops))
    }

    fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
        // Collection may already have ended, so use a separate bounded final sample
        self.revalidate(
            Instant::now() + FINAL_SCOPE_TIMEOUT,
            &AtomicBool::new(false),
        )?;
        let mut descriptors = [PollFd::new(self.socket.as_fd(), PollFlags::POLLIN)];
        loop {
            match poll(&mut descriptors, 0_u16) {
                Ok(_) => break,
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(packet::errno(error)),
            }
        }
        let events = descriptors
            .first()
            .and_then(PollFd::revents)
            .ok_or_else(|| io::Error::other("packet socket readiness was unavailable"))?;
        if events.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL) {
            return Err(io::Error::other(
                "packet socket readiness reported an error",
            ));
        }
        Ok(Some(events.contains(PollFlags::POLLIN)))
    }
}

pub fn deadline_status(now: Instant, deadline: Instant, backend: Instant) -> Option<ReceiveEvent> {
    // When both are past, preserve the deadline that actually ended first
    if now >= backend && backend < deadline {
        Some(ReceiveEvent::BackendTimedOut)
    } else if now >= deadline {
        Some(ReceiveEvent::TimedOut)
    } else {
        None
    }
}

fn post_read_result(
    validation: io::Result<()>,
    deadline: Instant,
) -> io::Result<Option<ReceiveEvent>> {
    match validation {
        Err(error) if error.kind() == io::ErrorKind::TimedOut && Instant::now() >= deadline => {
            Ok(Some(ReceiveEvent::BackendTimedOut))
        }
        Err(error) => Err(error),
        Ok(()) if Instant::now() >= deadline => Ok(Some(ReceiveEvent::BackendTimedOut)),
        Ok(()) => Ok(None),
    }
}

fn discover_verified_ipv6(
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<crate::ndp::NdpInterfaceInfo> {
    let current = crate::ndp::discover_until(selector, deadline, cancelled)?;
    if current.interface().identity() != info.identity() {
        return Err(io::Error::other("interface changed during IPv6 admission"));
    }
    if current.interface().vlan() != info.vlan() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            crate::VlanScopeChanged,
        ));
    }
    Ok(current)
}

fn verify_admission(
    intent: &Intent,
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    intent.validate(info)?;
    if let IntentKind::Ndp {
        source,
        target,
        prefix_len,
    } = intent.kind()
    {
        let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
        let prepared =
            crate::ndp::prepare(&current, Some(*source), *target, None, intent.limits())?;
        if prepared.source_mac() != intent.source_mac()
            || prepared.prefix_len() != *prefix_len
            || prepared.frame() != intent.frame()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NDP request does not match the selected IPv6 assignment",
            ));
        }
        if !source.is_unicast_link_local() {
            // A configured prefix alone cannot establish a global on-link target
            crate::route::verify_on_link(
                selector,
                info.identity(),
                *source,
                *target,
                deadline,
                cancelled,
            )?;
        }
    } else if let IntentKind::RouterSolicit { source } | IntentKind::Dhcpv6 { source, .. } =
        intent.kind()
    {
        verify_link_local_admission(intent, *source, info, selector, deadline, cancelled)?;
    } else if let IntentKind::Extended(extended) = intent.kind() {
        verify_extended_ipv6_admission(intent, extended, info, selector, deadline, cancelled)?;
    }
    Ok(())
}

fn verify_link_local_admission(
    intent: &Intent,
    source: std::net::Ipv6Addr,
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
    let (mac, verified_source) = crate::ndp::select_link_local(&current, Some(source))?;
    if mac != intent.source_mac() || verified_source != source {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv6 link-local request does not match the selected interface assignment",
        ));
    }
    Ok(())
}

fn verify_extended_ipv6_admission(
    intent: &Intent,
    extended: &crate::intent::ExtendedIntentKind,
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    match extended {
        crate::intent::ExtendedIntentKind::RaGuard { source_ip, .. }
        | crate::intent::ExtendedIntentKind::VrrpV3 {
            family:
                crate::intent::VrrpFamily::Ipv6 {
                    source: source_ip, ..
                },
            ..
        } => verify_link_local_admission(intent, *source_ip, info, selector, deadline, cancelled)?,
        crate::intent::ExtendedIntentKind::Dhcpv6Shield {
            server_ip,
            client_ip,
            ..
        } => {
            verify_extended_dhcpv6_shield(
                info, selector, *server_ip, *client_ip, deadline, cancelled,
            )?;
        }
        crate::intent::ExtendedIntentKind::NeighborOverride {
            observer_ip,
            target_ip,
            prefix_len,
            ..
        } => {
            verify_extended_neighbor_override(
                info,
                selector,
                *observer_ip,
                *target_ip,
                *prefix_len,
                deadline,
                cancelled,
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn verify_extended_dhcpv6_shield(
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    server_ip: std::net::Ipv6Addr,
    client_ip: std::net::Ipv6Addr,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
    if current.interface().mtu() < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DHCPv6 Shield requires an IPv6-sized MTU",
        ));
    }
    let eligible_source = current.assignments().iter().copied().any(|assignment| {
        crate::ndp::is_eligible(assignment)
            && assignment.address() == server_ip
            && server_ip.is_unicast_link_local() == client_ip.is_unicast_link_local()
            && crate::ndp::prefix_contains(assignment.address(), assignment.prefix_len(), client_ip)
    });
    if !eligible_source {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DHCPv6 Shield requires an eligible on-link IPv6 server assignment",
        ));
    }
    if !server_ip.is_unicast_link_local() {
        crate::route::verify_on_link(
            selector,
            info.identity(),
            server_ip,
            client_ip,
            deadline,
            cancelled,
        )?;
    }
    Ok(())
}

fn verify_extended_neighbor_override(
    info: &InterfaceInfo,
    selector: &InterfaceSelector,
    observer_ip: std::net::Ipv6Addr,
    target_ip: std::net::Ipv6Addr,
    prefix_len: u8,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    let current = discover_verified_ipv6(info, selector, deadline, cancelled)?;
    if current.interface().mtu() < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "neighbor override requires an IPv6-sized MTU",
        ));
    }
    let matched = current.assignments().iter().copied().find(|assignment| {
        crate::ndp::is_eligible(*assignment)
            && assignment.prefix_len() == prefix_len
            && assignment.address().is_unicast_link_local() == observer_ip.is_unicast_link_local()
            && crate::ndp::prefix_contains(assignment.address(), prefix_len, observer_ip)
            && crate::ndp::prefix_contains(assignment.address(), prefix_len, target_ip)
    });
    let Some(assignment) = matched else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "neighbor override requires an eligible matching IPv6 prefix assignment",
        ));
    };
    if !observer_ip.is_unicast_link_local() {
        crate::route::verify_on_link(
            selector,
            info.identity(),
            assignment.address(),
            observer_ip,
            deadline,
            cancelled,
        )?;
        crate::route::verify_on_link(
            selector,
            info.identity(),
            assignment.address(),
            target_ip,
            deadline,
            cancelled,
        )?;
    }
    Ok(())
}
