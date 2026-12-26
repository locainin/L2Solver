//! Bounded DHCP server assessment state machine

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_capture::CapturedFrame;
use smoltcp::wire::DhcpMessageType;

use crate::{ActiveLink, Limits, RunError, RunSummary, session};

use super::types::{
    DhcpRogueServerError, DhcpRogueServerOutcome, DhcpRogueServerReport, DhcpServerFinalResponse,
    DhcpServerLease, DhcpServerScope, lease_matches_scope,
};
use super::wire::{client_message, encode_reply};

/// One fixed OFFER followed by one typed ACK or NAK for one authorized transaction
#[derive(Clone, Debug)]
pub struct DhcpRogueServerProbe {
    scope: DhcpServerScope,
    lease: DhcpServerLease,
    final_response: DhcpServerFinalResponse,
    limits: Limits,
    offer_frame: Vec<u8>,
    ack_frame: Vec<u8>,
    nak_frame: Vec<u8>,
}

impl DhcpRogueServerProbe {
    /// Prepare every possible response before any link is opened
    ///
    /// # Errors
    /// Rejects lease endpoints outside the server subnet or allocation and encoding failures
    pub fn new(
        scope: DhcpServerScope,
        lease: DhcpServerLease,
        final_response: DhcpServerFinalResponse,
        limits: Limits,
    ) -> Result<Self, DhcpRogueServerError> {
        if !lease_matches_scope(scope, &lease) {
            return Err(DhcpRogueServerError::InvalidLease);
        }
        let offer_frame = encode_reply(scope, &lease, DhcpMessageType::Offer)?;
        let ack_frame = encode_reply(scope, &lease, DhcpMessageType::Ack)?;
        let nak_frame = encode_reply(scope, &lease, DhcpMessageType::Nak)?;
        Ok(Self {
            scope,
            lease,
            final_response,
            limits,
            offer_frame,
            ack_frame,
            nak_frame,
        })
    }

    /// Return the admitted server and client identities
    #[must_use]
    pub const fn scope(&self) -> DhcpServerScope {
        self.scope
    }

    /// Return the single offered lease configuration
    #[must_use]
    pub const fn lease(&self) -> &DhcpServerLease {
        &self.lease
    }

    /// Return the configured terminal response
    #[must_use]
    pub const fn final_response(&self) -> DhcpServerFinalResponse {
        self.final_response
    }

    /// Return the admitted time and capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact fixed DHCPOFFER frame
    #[must_use]
    pub fn offer_frame(&self) -> &[u8] {
        &self.offer_frame
    }

    /// Borrow the exact fixed DHCPACK frame
    #[must_use]
    pub fn ack_frame(&self) -> &[u8] {
        &self.ack_frame
    }

    /// Borrow the exact fixed DHCPNAK frame
    #[must_use]
    pub fn nak_frame(&self) -> &[u8] {
        &self.nak_frame
    }

    /// Run the finite exchange under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the exchange begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DhcpRogueServerReport, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Run both receive phases and at most two sends under one absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the exchange begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DhcpRogueServerReport, RunError> {
        // Clamp once at entry so all exchange phases share one admitted timeout ceiling
        let deadline = deadline.min(session::deadline_for(self.limits)?);
        let (discovery, discover_frame) = self.listen_for(
            link,
            self.limits,
            cancelled,
            deadline,
            DhcpMessageType::Discover,
        )?;
        if discover_frame.is_none() {
            return Ok(DhcpRogueServerReport {
                outcome: DhcpRogueServerOutcome::NoDiscover,
                discovery,
                offer: None,
                request: None,
                final_response: None,
                discover_frame,
                request_frame: None,
            });
        }

        // Keep socket acceptance separate from captured client behavior in the final report
        let offer =
            session::send_only_until(link, self.offer_frame(), self.limits, cancelled, deadline)?;
        if offer.sent_packets() != 1 {
            return Ok(DhcpRogueServerReport {
                outcome: DhcpRogueServerOutcome::OfferNotSent,
                discovery,
                offer: Some(offer),
                request: None,
                final_response: None,
                discover_frame,
                request_frame: None,
            });
        }

        let (request, request_frame) =
            self.listen_for_request(link, &discovery, &offer, cancelled, deadline)?;
        if request_frame.is_none() {
            return Ok(DhcpRogueServerReport {
                outcome: DhcpRogueServerOutcome::NoRequest,
                discovery,
                offer: Some(offer),
                request: Some(request),
                final_response: None,
                discover_frame,
                request_frame,
            });
        }

        let terminal = match self.final_response {
            DhcpServerFinalResponse::Ack => self.ack_frame(),
            DhcpServerFinalResponse::Nak => self.nak_frame(),
        };
        let final_summary =
            session::send_only_until(link, terminal, self.limits, cancelled, deadline)?;
        let outcome = if final_summary.sent_packets() == 1 {
            match self.final_response {
                DhcpServerFinalResponse::Ack => DhcpRogueServerOutcome::Acknowledged,
                DhcpServerFinalResponse::Nak => DhcpRogueServerOutcome::Rejected,
            }
        } else {
            DhcpRogueServerOutcome::FinalResponseNotSent
        };
        Ok(DhcpRogueServerReport {
            outcome,
            discovery,
            offer: Some(offer),
            request: Some(request),
            final_response: Some(final_summary),
            discover_frame,
            request_frame,
        })
    }

    fn listen_for_request(
        &self,
        link: &mut impl ActiveLink,
        discovery: &RunSummary,
        offer: &RunSummary,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<(RunSummary, Option<CapturedFrame>), RunError> {
        // Refuse to proceed with an unbounded Request phase when pre-send accounting is unavailable
        let Some(offer_pre_send) = offer.pre_send_usage() else {
            return Ok((
                session::exhausted_listen(link, crate::StopReason::AccountingUnavailable),
                None,
            ));
        };
        // Carry the remaining shared capture budget into the Request phase instead of resetting Limits
        let used_packets = discovery
            .received_packets()
            .saturating_add(offer_pre_send.packets());
        let used_bytes = discovery
            .received_bytes()
            .saturating_add(offer_pre_send.bytes());
        let remaining_packets = self
            .limits
            .max_received_packets()
            .saturating_sub(used_packets);
        let remaining_bytes = self.limits.max_received_bytes().saturating_sub(used_bytes);
        if remaining_packets == 0 {
            return Ok((
                session::exhausted_listen(link, crate::StopReason::PacketLimit),
                None,
            ));
        }
        if remaining_bytes == 0 {
            return Ok((
                session::exhausted_listen(link, crate::StopReason::ByteLimit),
                None,
            ));
        }
        let request_limits = Limits::new(self.limits.timeout(), remaining_packets, remaining_bytes)
            .unwrap_or(self.limits);
        self.listen_for(
            link,
            request_limits,
            cancelled,
            deadline,
            DhcpMessageType::Request,
        )
    }

    fn listen_for(
        &self,
        link: &mut impl ActiveLink,
        limits: Limits,
        cancelled: &AtomicBool,
        deadline: Instant,
        expected: DhcpMessageType,
    ) -> Result<(RunSummary, Option<CapturedFrame>), RunError> {
        let mut matched = None;
        let summary = session::run_listen_until(link, limits, cancelled, deadline, |captured| {
            if client_message(captured.bytes(), self.scope, &self.lease, expected) {
                matched = Some(captured);
                true
            } else {
                false
            }
        })?;
        Ok((summary, matched))
    }
}
