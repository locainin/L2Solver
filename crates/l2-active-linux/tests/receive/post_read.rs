use std::{
    error::Error,
    io,
    time::{Duration, Instant},
};

use l2_active::ReceiveEvent;

#[test]
fn completed_validation_before_backend_deadline_allows_the_frame() -> Result<(), Box<dyn Error>> {
    assert!(super::post_read_result(Ok(()), Instant::now() + Duration::from_secs(1))?.is_none());
    Ok(())
}

#[test]
fn expired_backend_deadline_after_consumption_is_a_backend_timeout() -> Result<(), Box<dyn Error>> {
    for validation in [Ok(()), Err(io::Error::from(io::ErrorKind::TimedOut))] {
        assert!(matches!(
            super::post_read_result(validation, Instant::now())?,
            Some(ReceiveEvent::BackendTimedOut)
        ));
    }
    Ok(())
}

#[test]
fn earlier_lookup_timeout_and_cancellation_remain_errors() -> Result<(), Box<dyn Error>> {
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::Interrupted] {
        let error = super::post_read_result(
            Err(io::Error::from(kind)),
            Instant::now() + Duration::from_secs(1),
        )
        .err()
        .ok_or("expected validation error")?;
        assert_eq!(error.kind(), kind);
    }
    Ok(())
}

#[test]
fn observed_vlan_scope_change_takes_priority_over_an_expired_deadline() -> Result<(), Box<dyn Error>>
{
    let changed = io::Error::new(io::ErrorKind::InvalidData, crate::VlanScopeChanged);
    let error = super::post_read_result(Err(changed), Instant::now())
        .err()
        .ok_or("expected VLAN scope failure")?;
    assert!(matches!(
        error.get_ref(),
        Some(source) if source.is::<crate::VlanScopeChanged>()
    ));
    Ok(())
}

#[test]
fn send_retry_handles_eintr_and_wouldblock_without_consuming_budget() {
    use std::sync::atomic::AtomicBool;

    let deadline = Instant::now() + Duration::from_secs(1);
    let cancelled = AtomicBool::new(false);
    let mut attempts = 0_usize;
    let mut waits = 0_usize;
    let outcome = super::send_with_retry(
        deadline,
        &cancelled,
        || {
            attempts += 1;
            match attempts {
                1 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                2 => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                _ => Ok(60),
            }
        },
        |_| {
            waits += 1;
            Ok(())
        },
    );
    assert!(matches!(outcome, super::SendRetryResult::Sent(60)));
    assert_eq!((attempts, waits), (3, 1));

    // Cancellation during transient retries returns Transient without burning send_attempts
    let cancelled = AtomicBool::new(false);
    let outcome = super::send_with_retry(
        deadline,
        &cancelled,
        || Err(io::Error::from(io::ErrorKind::WouldBlock)),
        |_| {
            cancelled.store(true, std::sync::atomic::Ordering::Release);
            Ok(())
        },
    );
    assert!(
        matches!(outcome, super::SendRetryResult::Transient(error) if error.kind() == io::ErrorKind::Interrupted)
    );

    // Non-transient kernel errors are classified as Terminal
    let outcome = super::send_with_retry(
        deadline,
        &AtomicBool::new(false),
        || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        |_| Ok(()),
    );
    assert!(
        matches!(outcome, super::SendRetryResult::Terminal(error) if error.kind() == io::ErrorKind::PermissionDenied)
    );
}
