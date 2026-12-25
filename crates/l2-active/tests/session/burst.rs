use std::{
    error::Error,
    io,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use crate::{Limits, PreSendUsage, StopReason};

mod support {
    use crate as l2_active;
    include!("../support/link.rs");
}

#[test]
fn first_send_failure_still_records_the_actual_pre_send_drain() -> Result<(), Box<dyn Error>> {
    let _capture_constructor_coverage =
        support::captured(Vec::new(), Some(support::identity()?), 0)?;
    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
    let mut link = support::Link::new(Vec::new(), Some(0))?;
    link.pre_send = Some(PreSendUsage::new(2, 120));
    link.send_error = Some(io::ErrorKind::BrokenPipe);
    let summary = super::run_burst_until(
        &mut link,
        &[7; 60],
        NonZeroU8::new(3).ok_or("invalid repetition fixture")?,
        Duration::ZERO,
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert_eq!(summary.stop_reason(), StopReason::TransportError);
    assert_eq!(summary.sent_packets(), 0);
    assert_eq!(summary.pre_send_usage(), Some(PreSendUsage::new(2, 120)));
    assert_eq!(summary.total_received_packets(), Some(2));
    Ok(())
}

#[test]
fn invalid_pre_send_accounting_cannot_be_overwritten_by_collection() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
    let mut link = support::Link::new(Vec::new(), Some(0))?;
    link.pre_send = Some(PreSendUsage::new(0, 1));
    let summary = super::run_burst_until(
        &mut link,
        &[7; 60],
        NonZeroU8::MIN,
        Duration::ZERO,
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert_eq!(summary.stop_reason(), StopReason::BackendViolation);
    assert_eq!(summary.sent_packets(), 1);
    assert_eq!(summary.received_packets(), 0);
    Ok(())
}

#[test]
fn sequence_refreshes_pre_send_accounting_after_each_send() -> Result<(), Box<dyn Error>> {
    struct GrowingDrainLink {
        source: l2_capture::LinuxInterfaceIdentity,
        sends: u32,
        pre_send_calls: u32,
    }

    impl crate::ActiveLink for GrowingDrainLink {
        fn interface(&self) -> l2_capture::LinuxInterfaceIdentity {
            self.source
        }
        fn send(
            &mut self,
            _frame: &[u8],
            _deadline: Instant,
            _cancelled: &AtomicBool,
        ) -> io::Result<()> {
            self.sends += 1;
            Ok(())
        }
        fn receive(
            &mut self,
            _deadline: Instant,
            _cancelled: &AtomicBool,
            _max_bytes: usize,
        ) -> io::Result<crate::ReceiveEvent> {
            Ok(crate::ReceiveEvent::TimedOut)
        }
        fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
            self.pre_send_calls += 1;
            // Each send drains 2 more frames (60 bytes each)
            Ok(Some(PreSendUsage::new(
                self.sends * 2,
                u64::from(self.sends) * 120,
            )))
        }
        fn capture_loss(&mut self) -> io::Result<Option<u64>> {
            Ok(Some(0))
        }
        fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
            Ok(Some(false))
        }
    }

    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
    let mut link = GrowingDrainLink {
        source: support::identity()?,
        sends: 0,
        pre_send_calls: 0,
    };
    let summary = super::run_burst_until(
        &mut link,
        &[7; 60],
        NonZeroU8::new(3).ok_or("invalid repetition fixture")?,
        Duration::ZERO,
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert_eq!(summary.sent_packets(), 3);
    assert_eq!(link.pre_send_calls, 3);
    assert_eq!(summary.pre_send_usage(), Some(PreSendUsage::new(6, 360)));
    Ok(())
}

#[test]
fn burst_error_accounting() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;

    // NetworkDown and NotConnected map to StopReason::InterfaceDown
    for kind in [io::ErrorKind::NetworkDown, io::ErrorKind::NotConnected] {
        let mut link = support::Link::new(Vec::new(), Some(0))?;
        link.send_error = Some(kind);
        let summary = super::run_burst_until(
            &mut link,
            &[7; 60],
            NonZeroU8::MIN,
            Duration::ZERO,
            limits,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(1),
            |_| false,
        )?;
        assert_eq!(summary.stop_reason(), StopReason::InterfaceDown);
        assert_eq!(summary.sent_packets(), 0);
    }

    // Missing pre-send usage after a successful send stops with AccountingUnavailable
    let mut missing = support::Link::new(Vec::new(), Some(0))?;
    missing.pre_send = None;
    let summary = super::run_burst_until(
        &mut missing,
        &[7; 60],
        NonZeroU8::MIN,
        Duration::ZERO,
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert_eq!(summary.stop_reason(), StopReason::AccountingUnavailable);
    assert_eq!(summary.sent_packets(), 1);
    assert_eq!(summary.total_received_packets(), None);
    Ok(())
}

#[test]
fn cleanup_skipped_unsent() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(200), 8, 4096)?;
    let stimulus = [1_u8; 60];
    let cleanup = [2_u8; 60];

    // Pre-cancelled never sends stimulus or cleanup
    let mut pre_cancel = support::Link::new(Vec::new(), Some(0))?;
    let summary = super::run_cleanup_sequence_until(
        &mut pre_cancel,
        &[&stimulus],
        &cleanup,
        Duration::from_millis(20),
        limits,
        &AtomicBool::new(true),
        Instant::now() + Duration::from_secs(1),
    )?;
    assert_eq!(summary.stop_reason(), StopReason::Cancelled);
    assert!(!summary.send_attempted());
    assert!(!summary.cleanup_transmitted());
    assert_eq!(pre_cancel.sent.len(), 0);

    // Transport error on first stimulus does not transmit cleanup
    let mut fail_link = support::Link::new(Vec::new(), Some(0))?;
    fail_link.send_error = Some(io::ErrorKind::BrokenPipe);
    let failed = super::run_cleanup_sequence_until(
        &mut fail_link,
        &[&stimulus],
        &cleanup,
        Duration::from_millis(20),
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
    )?;
    assert_eq!(failed.stop_reason(), StopReason::TransportError);
    assert_eq!(failed.sent_packets(), 0);
    assert!(!failed.cleanup_transmitted());
    Ok(())
}

#[test]
fn cleanup_accounting_failure_is_not_masked_by_prior_interruption() -> Result<(), Box<dyn Error>> {
    struct CleanupAccountingLink {
        source: l2_capture::LinuxInterfaceIdentity,
        sends: u32,
        fail_with: Option<PreSendUsage>,
    }

    impl crate::ActiveLink for CleanupAccountingLink {
        fn interface(&self) -> l2_capture::LinuxInterfaceIdentity {
            self.source
        }
        fn send(
            &mut self,
            _frame: &[u8],
            _deadline: Instant,
            cancelled: &AtomicBool,
        ) -> io::Result<()> {
            self.sends += 1;
            // Cancel right after stimulus 1 so stimulus 2 is interrupted and cleanup runs
            if self.sends == 1 {
                cancelled.store(true, std::sync::atomic::Ordering::Release);
            }
            Ok(())
        }
        fn receive(
            &mut self,
            _deadline: Instant,
            _cancelled: &AtomicBool,
            _max_bytes: usize,
        ) -> io::Result<crate::ReceiveEvent> {
            Ok(crate::ReceiveEvent::TimedOut)
        }
        fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
            if self.sends >= 2 {
                Ok(self.fail_with)
            } else {
                Ok(Some(PreSendUsage::new(0, 0)))
            }
        }
        fn capture_loss(&mut self) -> io::Result<Option<u64>> {
            Ok(Some(0))
        }
        fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
            Ok(Some(false))
        }
    }

    let limits = Limits::new(Duration::from_millis(200), 8, 4096)?;
    let s1 = [1_u8; 60];
    let s2 = [2_u8; 60];
    let cleanup = [3_u8; 60];

    for (fail_with, expected) in [
        (None, StopReason::AccountingUnavailable),
        (Some(PreSendUsage::new(0, 1)), StopReason::BackendViolation),
    ] {
        let mut link = CleanupAccountingLink {
            source: support::identity()?,
            sends: 0,
            fail_with,
        };
        let summary = super::run_cleanup_sequence_until(
            &mut link,
            &[&s1, &s2],
            &cleanup,
            Duration::from_millis(10),
            limits,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(1),
        )?;
        assert!(summary.cleanup_transmitted());
        assert_eq!(summary.stop_reason(), expected);
    }
    Ok(())
}

#[test]
fn send_only_records_quality_and_empty_sequences_do_not_mark_send_attempted()
-> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(200), 8, 4096)?;
    let frame = [7_u8; 60];

    let mut link = support::Link::new(Vec::new(), Some(5))?;
    link.backlog = Some(true);
    let summary = super::send_only_until(
        &mut link,
        &frame,
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
    )?;
    assert_eq!(summary.sent_packets(), 1);
    assert_eq!(summary.capture_loss(), Some(5));
    assert_eq!(summary.capture_backlog(), Some(true));

    let mut empty_seq = support::Link::new(Vec::new(), Some(0))?;
    let seq_summary = super::run_sequence_until(
        &mut empty_seq,
        std::iter::empty::<&[u8]>(),
        Duration::from_millis(10),
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert!(!seq_summary.send_attempted());
    assert_eq!(seq_summary.sent_packets(), 0);

    let mut empty_cleanup = support::Link::new(Vec::new(), Some(0))?;
    let cleanup_summary = super::run_cleanup_sequence_until(
        &mut empty_cleanup,
        &[],
        &frame,
        Duration::from_millis(10),
        limits,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
    )?;
    assert!(!cleanup_summary.send_attempted());
    assert!(!cleanup_summary.cleanup_transmitted());
    Ok(())
}
