use l2_canary::{AgentId, Canary, CanaryIdentity, MAX_REPLAY_IDENTITIES, ReplayError, ReplayGuard};

use super::support::{TestResult, canary_with_byte, canary_with_index, canary_with_run, verified};

#[test]
fn reports_state_and_rejects_duplicate_and_stale_sequences() -> TestResult {
    let mut guard = ReplayGuard::new();
    assert!(guard.is_empty());
    assert_eq!(guard.len(), 0);

    let first = verified(&canary_with_byte(1, 10)?)?;
    assert_eq!(guard.accept(&first), Ok(()));
    assert!(!guard.is_empty());
    assert_eq!(guard.len(), 1);
    assert_eq!(
        guard.accept(&first),
        Err(ReplayError::NonIncreasing {
            previous: 10,
            sequence: 10,
        })
    );
    assert_eq!(
        guard.accept(&verified(&canary_with_byte(1, 9)?)?),
        Err(ReplayError::NonIncreasing {
            previous: 10,
            sequence: 9,
        })
    );
    assert_eq!(guard.accept(&verified(&canary_with_byte(1, 11)?)?), Ok(()));
    assert_eq!(guard.len(), 1);
    assert_eq!(guard.accept(&verified(&canary_with_byte(2, 1)?)?), Ok(()));
    assert_eq!(guard.len(), 2);
    Ok(())
}

#[test]
fn max_sequence_and_isolated_guards() -> TestResult {
    let mut guard = ReplayGuard::new();
    let near_max = verified(&canary_with_run([0x10; 16], u64::MAX - 1)?)?;
    let max = verified(&canary_with_run([0x10; 16], u64::MAX)?)?;
    assert_eq!(guard.accept(&near_max), Ok(()));
    assert_eq!(guard.accept(&max), Ok(()));
    assert_eq!(
        guard.accept(&near_max),
        Err(ReplayError::NonIncreasing {
            previous: u64::MAX,
            sequence: u64::MAX - 1,
        })
    );
    assert_eq!(guard.len(), 1);

    let mut fresh = ReplayGuard::default();
    fresh.accept(&near_max)?;
    assert_eq!(fresh.len(), 1);
    Ok(())
}

#[test]
fn full_guard_enforces_limit_and_preserves_watermarks() -> TestResult {
    let mut guard = ReplayGuard::new();
    for id in 1..=MAX_REPLAY_IDENTITIES {
        let index = u16::try_from(id)?;
        assert_eq!(
            guard.accept(&verified(&canary_with_index(index, 1)?)?),
            Ok(())
        );
    }
    assert_eq!(guard.len(), MAX_REPLAY_IDENTITIES);

    let overflow_index = u16::try_from(MAX_REPLAY_IDENTITIES + 1)?;
    assert_eq!(
        guard.accept(&verified(&canary_with_index(overflow_index, 1)?)?),
        Err(ReplayError::IdentityLimit {
            max: MAX_REPLAY_IDENTITIES,
        })
    );

    // Existing entries still advance and keep independent watermarks while at capacity
    assert_eq!(guard.accept(&verified(&canary_with_index(1, 2)?)?), Ok(()));
    assert_eq!(
        guard.accept(&verified(&canary_with_index(1, 1)?)?),
        Err(ReplayError::NonIncreasing {
            previous: 2,
            sequence: 1,
        })
    );
    let last_index = u16::try_from(MAX_REPLAY_IDENTITIES)?;
    assert_eq!(
        guard.accept(&verified(&canary_with_index(last_index, 1)?)?),
        Err(ReplayError::NonIncreasing {
            previous: 1,
            sequence: 1,
        })
    );
    assert_eq!(guard.len(), MAX_REPLAY_IDENTITIES);
    Ok(())
}

#[test]
fn includes_source_and_destination_in_replay_key() -> TestResult {
    let mut guard = ReplayGuard::new();
    let value = canary_with_byte(7, 5)?;
    assert_eq!(guard.accept(&verified(&value)?), Ok(()));

    let mut diff_src = value.source_agent_id().bytes();
    if let Some(first) = diff_src.first_mut() {
        *first ^= 1;
    }
    let src_canary = Canary::new(
        CanaryIdentity::new(
            value.run_id(),
            AgentId::new(diff_src)?,
            value.destination_agent_id(),
        )?,
        value.sequence(),
        value.nonce(),
    )?;
    assert_eq!(guard.accept(&verified(&src_canary)?), Ok(()));

    let mut diff_dst = value.destination_agent_id().bytes();
    if let Some(first) = diff_dst.first_mut() {
        *first ^= 1;
    }
    let dst_canary = Canary::new(
        CanaryIdentity::new(
            value.run_id(),
            value.source_agent_id(),
            AgentId::new(diff_dst)?,
        )?,
        value.sequence(),
        value.nonce(),
    )?;
    assert_eq!(guard.accept(&verified(&dst_canary)?), Ok(()));
    assert_eq!(guard.len(), 3);
    Ok(())
}
