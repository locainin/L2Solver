//! Transmit one authenticated canary frame and collect verified arrivals

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_canary::{ETHER_TYPE, SessionKey, UnverifiedCanary};
use l2_core::FrameField;
use l2_onpath::MacAddress;

use crate::{ActiveLink, RunError, RunSummary, session};

use super::{BROADCAST_MAC, CanaryMonitor, CanaryObservation, CanaryReport, CanaryTx};

const MAX_OBSERVATIONS: usize = 16;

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

        let summary =
            session::run_listen_until(link, self.limits(), cancelled, deadline, |frame| {
                let Ok(ethernet) = l2_core::decode(frame.bytes()) else {
                    unmatched_packets += 1;
                    return false;
                };
                if !ethernet.vlan_tags.is_empty()
                    || ethernet.field != FrameField::EtherType(ETHER_TYPE)
                    || (ethernet.destination != BROADCAST_MAC
                        && ethernet.destination != receiver_bytes)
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
            })?;
        Ok(CanaryReport {
            observations,
            invalid_canary_frames,
            unmatched_packets,
            summary,
        })
    }
}
