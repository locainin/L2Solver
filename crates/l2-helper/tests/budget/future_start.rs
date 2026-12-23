use std::time::{Duration, Instant};

use super::{BudgetError, SessionBudget, SessionLimits};

#[test]
fn budget_accepts_current_but_not_future_start() -> Result<(), BudgetError> {
    let limits = SessionLimits::new(1, 1, Duration::from_secs(1))?;
    let now = Instant::now();
    // Consecutive clock reads may return the same instant
    let budget = SessionBudget::start_at(limits, now, now)?;
    assert_eq!((budget.frames(), budget.bytes()), (0, 0));
    let future = now + Duration::from_nanos(1);
    assert!(matches!(
        SessionBudget::start_at(limits, future, now),
        Err(BudgetError::FutureStart)
    ));
    Ok(())
}

#[test]
fn expiry_blocks_new_frames_but_preserves_queued_replies() -> Result<(), Box<dyn std::error::Error>>
{
    let duration = Duration::from_secs(1);
    let limits = SessionLimits::new(2, 8, duration)?;
    let now = Instant::now();
    let started = now.checked_sub(duration).ok_or("clock underflow")?;
    let mut budget = SessionBudget::start_at(limits, started, now)?;

    // Model a reply already enqueued when the deadline passed
    budget.commit_reserved(5)?;
    assert_eq!(budget.commit(3), Err(BudgetError::Deadline));
    assert_eq!((budget.frames(), budget.bytes()), (1, 5));
    Ok(())
}
