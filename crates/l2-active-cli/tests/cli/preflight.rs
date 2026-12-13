use std::{io, sync::atomic::AtomicBool};

use super::cancelled_discovery;
use crate::Error;

#[cfg(target_os = "linux")]
#[test]
fn lookup_respects_both_deadlines() -> Result<(), Error> {
    use std::time::{Duration, Instant};

    let now = Instant::now();
    // Even a budget that is already exhausted must reach discovery unchanged
    assert_eq!(super::lookup_deadline(now)?, now);
    let short = now + Duration::from_millis(500);
    assert_eq!(super::lookup_deadline(short)?, short);

    // A longer operation still caps each lookup at two seconds
    let lookup = super::lookup_deadline(now + Duration::from_secs(30))?;
    assert!(lookup >= now + Duration::from_secs(2));
    assert!(lookup <= Instant::now() + Duration::from_secs(2));
    Ok(())
}

#[test]
fn interrupted_discovery_is_cancelled_only_when_cancellation_was_requested() {
    let interrupted = || Error::Discovery(io::Error::new(io::ErrorKind::Interrupted, "stopped"));
    assert!(matches!(
        cancelled_discovery::<()>(Err(interrupted()), &AtomicBool::new(true)),
        Ok(None)
    ));
    assert!(matches!(
        cancelled_discovery::<()>(Err(interrupted()), &AtomicBool::new(false)),
        Err(Error::Discovery(_))
    ));
    let missing = Error::Discovery(io::Error::new(io::ErrorKind::NotFound, "missing"));
    assert!(matches!(
        cancelled_discovery::<()>(Err(missing), &AtomicBool::new(true)),
        Err(Error::Discovery(_))
    ));
    assert!(matches!(
        cancelled_discovery(Ok(4), &AtomicBool::new(false)),
        Ok(Some(4))
    ));
}
