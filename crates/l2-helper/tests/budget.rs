use std::time::Duration;

use l2_helper::{
    BudgetError, MAX_SESSION_BYTES, MAX_SESSION_DURATION, MAX_SESSION_FRAMES, SessionBudget,
    SessionLimits,
};

#[test]
fn session_limits_validate_bounds_and_ceilings() -> Result<(), BudgetError> {
    let one_sec = Duration::from_secs(1);
    assert!(SessionLimits::new(1, 1, one_sec).is_ok());
    let max = SessionLimits::new(MAX_SESSION_FRAMES, 67_108_864, MAX_SESSION_DURATION)?;
    assert_eq!(
        (max.max_frames(), max.max_bytes(), max.duration()),
        (MAX_SESSION_FRAMES, MAX_SESSION_BYTES, MAX_SESSION_DURATION)
    );

    for (frames, bytes, duration, expected) in [
        (0, 1, one_sec, BudgetError::ZeroFrameLimit),
        (1, 0, one_sec, BudgetError::ZeroByteLimit),
        (1, 1, Duration::ZERO, BudgetError::DurationTooShort),
        (
            1,
            1,
            Duration::from_nanos(999_999_999),
            BudgetError::DurationTooShort,
        ),
        (MAX_SESSION_FRAMES + 1, 1, one_sec, BudgetError::FrameLimit),
        (1, 67_108_865, one_sec, BudgetError::ByteLimit),
        (
            1,
            1,
            MAX_SESSION_DURATION + Duration::from_nanos(1),
            BudgetError::DurationTooLong,
        ),
    ] {
        assert_eq!(SessionLimits::new(frames, bytes, duration), Err(expected));
    }
    assert_eq!(
        BudgetError::ByteLimit.to_string(),
        "byte limit exceeds helper ceiling"
    );
    Ok(())
}

#[test]
fn session_budget_accounts_without_overflow() -> Result<(), Box<dyn std::error::Error>> {
    let mut budget = SessionBudget::start(SessionLimits::new(2, 4, Duration::from_secs(1))?);
    budget.reserve(3)?;
    budget.commit(3)?;
    assert_eq!((budget.frames(), budget.bytes()), (1, 3));
    assert_eq!(budget.reserve(2), Err(BudgetError::FrameWouldExceedBytes));
    assert_eq!(budget.commit(2), Err(BudgetError::FrameWouldExceedBytes));
    assert_eq!((budget.frames(), budget.bytes()), (1, 3));
    assert_eq!(
        budget.commit(usize::MAX),
        Err(BudgetError::FrameWouldExceedBytes)
    );
    budget.commit(1)?;
    assert_eq!((budget.frames(), budget.bytes()), (2, 4));
    assert_eq!(budget.reserve(1), Err(BudgetError::FrameWouldExceedCount));
    Ok(())
}
