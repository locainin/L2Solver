//! Transmit one authenticated canary frame and collect verified arrivals

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_canary::{ETHER_TYPE, SessionKey, UnverifiedCanary};
use l2_core::MacAddress;
use l2_core::{FrameField, TPID_8021Q, VlanTag};

use crate::{ActiveLink, RunError, RunSummary, session};

use super::{BROADCAST_MAC, CanaryMonitor, CanaryObservation, CanaryReport, CanaryTx};

// Monitor stops on the first authenticated canary arrival
const MAX_OBSERVATIONS: usize = 1;

impl CanaryTx {
    /// Transmit the prepared canary frame once and return immediately
    ///
    /// # Errors
    /// Returns an error if the deadline overflows before send
    pub fn send_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        session::send_only_until(link, self.frame(), self.limits(), cancelled, deadline)
    }
}

impl CanaryMonitor {
    /// Collect frames until the expected HMAC-verified canary arrives or the deadline expires
    ///
    /// # Errors
    /// Returns an error only for preparation failures before receiving
    #[expect(
        clippy::too_many_lines,
        reason = "the authenticated classifier and three explicit encapsulation scopes remain visible together"
    )]
    pub fn collect_until(
        &self,
        link: &mut impl ActiveLink,
        key: &SessionKey,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<CanaryReport, RunError> {
        let mut observations = Vec::new();
        observations
            .try_reserve_exact(MAX_OBSERVATIONS)
            .map_err(|_| RunError::Allocation)?;
        let mut invalid_canary_frames = 0_u32;
        let mut unmatched_packets = 0_u32;
        let receiver_bytes = self.receiver_mac().bytes();
        let expected_identity = self.expected_identity();
        let expected_sequence = self.expected_sequence();
        let expected_nonce = self.expected_nonce();
        let encapsulation = self.encapsulation();

        let mut classify = |frame: l2_capture::CapturedFrame| {
            let Ok(ethernet) = l2_core::decode(frame.bytes()) else {
                unmatched_packets += 1;
                return false;
            };
            if !matches_encapsulation(frame.metadata().vlan(), &ethernet.vlan_tags, encapsulation)
                || ethernet.field != FrameField::EtherType(ETHER_TYPE)
                || (ethernet.destination != BROADCAST_MAC && ethernet.destination != receiver_bytes)
            {
                unmatched_packets += 1;
                return false;
            }
            let Ok(source_mac) = MacAddress::new(ethernet.source) else {
                invalid_canary_frames += 1;
                return false;
            };
            let Ok(verified) = l2_canary::verify_for(
                UnverifiedCanary::new(ethernet.payload),
                key,
                &expected_identity,
            ) else {
                invalid_canary_frames += 1;
                return false;
            };
            let fields = verified.as_canary();
            if fields.sequence() != expected_sequence || fields.nonce() != expected_nonce {
                invalid_canary_frames += 1;
                return false;
            }
            observations.push(CanaryObservation {
                source_mac,
                destination_mac: ethernet.destination,
                verified,
                frame,
            });
            // Stop promptly once the exact authenticated canary arrival is proven
            true
        };
        let summary = match encapsulation {
            super::CanaryEncapsulation::Untagged => {
                session::run_listen_until(link, self.limits(), cancelled, deadline, &mut classify)?
            }
            super::CanaryEncapsulation::SingleTagged { vlan } => {
                // The shared scoped listener accepts auxiliary VLAN metadata for either supplied
                // identifier. Repeating the one admitted VLAN preserves that exact scope.
                session::run_listen_double_tag_until(
                    link,
                    self.limits(),
                    cancelled,
                    deadline,
                    vlan,
                    vlan,
                    &mut classify,
                )?
            }
            super::CanaryEncapsulation::DoubleTagged {
                outer_vlan,
                inner_vlan,
            } => session::run_listen_double_tag_until(
                link,
                self.limits(),
                cancelled,
                deadline,
                outer_vlan,
                inner_vlan,
                &mut classify,
            )?,
        };
        Ok(CanaryReport {
            observations,
            invalid_canary_frames,
            unmatched_packets,
            summary,
        })
    }
}

const fn matches_dot1q(tpid: u16, tci: u16, vlan: u16) -> bool {
    tpid == TPID_8021Q && tci & 0x0fff == vlan
}

const fn matches_encapsulation(
    auxiliary: Option<l2_capture::VlanAuxData>,
    tags: &[VlanTag],
    expected: super::CanaryEncapsulation,
) -> bool {
    match expected {
        super::CanaryEncapsulation::Untagged => auxiliary.is_none() && tags.is_empty(),
        super::CanaryEncapsulation::SingleTagged { vlan } => match (auxiliary, tags) {
            // An access-port receiver can see the authenticated payload after tag removal
            (None, []) => true,
            // A trunk or directly connected peer retains the transmitted tag inline or via RX offload
            (None, [tag]) => matches_dot1q(tag.tpid, tag.tci, vlan),
            (Some(aux), []) => matches_dot1q(aux.tpid, aux.tci, vlan),
            _ => false,
        },
        super::CanaryEncapsulation::DoubleTagged {
            outer_vlan,
            inner_vlan,
        } => match (auxiliary, tags) {
            // An access-port receiver sees the authenticated payload without a tag
            (None, []) => true,
            // A trunk receiver can retain only the target inner VLAN (inline or via RX offload)
            (None, [inner]) => matches_dot1q(inner.tpid, inner.tci, inner_vlan),
            (Some(aux), []) => matches_dot1q(aux.tpid, aux.tci, inner_vlan),
            // A directly connected capture peer retains both tags (with optional outer RX offload)
            (Some(outer), [inner]) => {
                matches_dot1q(outer.tpid, outer.tci, outer_vlan)
                    && matches_dot1q(inner.tpid, inner.tci, inner_vlan)
            }
            (None, [outer, inner]) => {
                matches_dot1q(outer.tpid, outer.tci, outer_vlan)
                    && matches_dot1q(inner.tpid, inner.tci, inner_vlan)
            }
            _ => false,
        },
    }
}
