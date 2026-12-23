use std::error::Error;

use l2_canary::{
    AgentKey, Canary, CanaryIdentity, MIN_KEY_LEN, ReplayError, ReplayGuard, RunId, SessionKey,
    UnverifiedCanary, encode, verify,
};

const RUN: [u8; l2_canary::ID_LEN] = [0x10; l2_canary::ID_LEN];
const SOURCE: [u8; l2_canary::ID_LEN] = [0x20; l2_canary::ID_LEN];
const DESTINATION: [u8; l2_canary::ID_LEN] = [0x30; l2_canary::ID_LEN];

fn canary(sequence: u64) -> Result<Canary, Box<dyn Error>> {
    let run = RunId::from_recorded(RUN)?;
    let source = l2_canary::AgentId::new(SOURCE)?;
    let destination = l2_canary::AgentId::new(DESTINATION)?;
    let identity = CanaryIdentity::new(run, source, destination)?;
    Ok(Canary::new(
        identity,
        sequence,
        [0x40; l2_canary::NONCE_LEN],
    )?)
}

fn verified(sequence: u64) -> Result<l2_canary::VerifiedCanary, Box<dyn Error>> {
    let value = canary(sequence)?;
    let agent_key = AgentKey::new(value.source_agent_id(), &[0x5a; MIN_KEY_LEN])?;
    let key = SessionKey::derive(&agent_key, &value.identity())?;
    let wire = encode(&value, &key)?;
    Ok(verify(UnverifiedCanary::new(&wire), &key)?)
}

#[test]
fn max_sequence_not_change_state() -> Result<(), Box<dyn Error>> {
    let mut guard = ReplayGuard::new();
    assert_eq!(guard.accept(&verified(u64::MAX - 1)?), Ok(()));
    assert_eq!(guard.accept(&verified(u64::MAX)?), Ok(()));
    assert_eq!(
        guard.accept(&verified(u64::MAX - 1)?),
        Err(ReplayError::NonIncreasing {
            previous: u64::MAX,
            sequence: u64::MAX - 1,
        })
    );
    assert_eq!(guard.len(), 1);

    assert_eq!(
        Canary::new(canary(1)?.identity(), 0, [0x40; l2_canary::NONCE_LEN]),
        Err(l2_canary::CanaryError::ZeroSequence)
    );
    assert_eq!(guard.len(), 1);
    Ok(())
}

#[test]
fn stale_rejection_preserves_local_history() -> Result<(), Box<dyn Error>> {
    let mut guard = ReplayGuard::new();
    let earlier = verified(3)?;
    let latest = verified(8)?;
    guard.accept(&latest)?;
    assert_eq!(
        guard.accept(&earlier),
        Err(ReplayError::NonIncreasing {
            previous: 8,
            sequence: 3,
        })
    );

    // A fresh guard starts independently even while the original remains live
    let mut fresh = ReplayGuard::default();
    fresh.accept(&earlier)?;
    assert_eq!(
        guard.accept(&latest),
        Err(ReplayError::NonIncreasing {
            previous: 8,
            sequence: 8,
        })
    );
    guard.accept(&verified(9)?)?;
    assert_eq!(guard.len(), 1);
    Ok(())
}

fn fresh_nonce(tag: u128) -> [u8; l2_canary::NONCE_LEN] {
    use std::{collections::hash_map::RandomState, hash::BuildHasher};
    let state = RandomState::new();
    let hi = state.hash_one(tag);
    let lo = state.hash_one(tag ^ u128::MAX);
    ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes()
}

#[test]
fn full_guard_preserves_existing_watermarks() -> Result<(), Box<dyn Error>> {
    let mut guard = ReplayGuard::new();
    let source = l2_canary::AgentId::new(SOURCE)?;
    let destination = l2_canary::AgentId::new(DESTINATION)?;
    let agent = AgentKey::new(source, &[7; MIN_KEY_LEN])?;
    let sample = |id: u128, sequence| -> Result<_, Box<dyn Error>> {
        let identity =
            CanaryIdentity::new(RunId::from_recorded(id.to_be_bytes())?, source, destination)?;
        let value = Canary::new(identity, sequence, fresh_nonce(id))?;
        let key = SessionKey::derive(&agent, &identity)?;
        let wire = encode(&value, &key)?;
        Ok(verify(UnverifiedCanary::new(&wire), &key)?)
    };
    let limit = l2_canary::MAX_REPLAY_IDENTITIES;
    for run in 1..=limit {
        guard.accept(&sample(run as u128, 1)?)?;
    }
    assert_eq!(
        guard.accept(&sample(limit as u128 + 1, 1)?),
        Err(ReplayError::IdentityLimit { max: limit })
    );
    guard.accept(&sample(1, 2)?)?;
    assert_eq!(
        guard.accept(&sample(1, 1)?),
        Err(ReplayError::NonIncreasing {
            previous: 2,
            sequence: 1
        })
    );
    // Neither overflow nor advancing the first run may replace or advance the last run
    assert_eq!(
        guard.accept(&sample(limit as u128, 1)?),
        Err(ReplayError::NonIncreasing {
            previous: 1,
            sequence: 1,
        })
    );
    assert_eq!(guard.len(), limit);
    Ok(())
}
