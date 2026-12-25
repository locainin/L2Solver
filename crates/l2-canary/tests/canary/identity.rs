use l2_canary::{
    AgentId, AgentIdError, Canary, CanaryError, CanaryIdentity, CanaryIdentityError, DecodeError,
    ID_LEN, KeyError, NONCE_LEN, ReplayError, RunId, RunIdError,
};

use super::support::{DESTINATION_ID, RUN_ID, SOURCE_ID, TestResult};

#[test]
fn agent_id_and_run_id_round_trip() -> TestResult {
    assert_eq!(AgentId::new([0; ID_LEN]), Err(AgentIdError::ReservedZero));
    let agent = AgentId::new(SOURCE_ID)?;
    assert_eq!(agent.bytes(), SOURCE_ID);
    assert_eq!(agent.as_bytes(), &SOURCE_ID);

    assert_ne!(RunId::generate()?.as_bytes(), &[0; ID_LEN]);
    let run = RunId::from_recorded([0x5a; ID_LEN])?;
    assert_eq!(run.as_bytes(), &[0x5a; ID_LEN]);
    assert_eq!(run.into_bytes(), [0x5a; ID_LEN]);
    assert_eq!(
        RunId::from_recorded([0; ID_LEN]),
        Err(RunIdError::ReservedZero)
    );
    Ok(())
}

#[test]
fn canary_identity_and_sequence_validation() -> TestResult {
    let run = RunId::from_recorded(RUN_ID)?;
    let source = AgentId::new(SOURCE_ID)?;
    let destination = AgentId::new(DESTINATION_ID)?;
    assert_eq!(
        CanaryIdentity::new(run, source, source),
        Err(CanaryIdentityError::SameAgent)
    );

    let identity = CanaryIdentity::new(run, source, destination)?;
    assert_eq!(
        Canary::new(identity, 0, [0xa0; NONCE_LEN]),
        Err(CanaryError::ZeroSequence)
    );

    let canary = Canary::new(identity, 7, [0xa0; NONCE_LEN])?;
    assert_eq!(canary.run_id(), run);
    assert_eq!(canary.source_agent_id(), source);
    assert_eq!(canary.destination_agent_id(), destination);
    assert_eq!(canary.sequence(), 7);
    assert_eq!(canary.nonce(), [0xa0; NONCE_LEN]);
    assert_eq!(canary.identity(), identity);
    Ok(())
}

#[test]
fn decode_error_messages_keep_context() {
    let cases = [
        (
            DecodeError::Truncated {
                needed: 96,
                available: 12,
            }
            .to_string(),
            "canary payload is truncated: need 96 bytes, have 12",
        ),
        (
            DecodeError::TrailingBytes {
                expected: 96,
                actual: 97,
            }
            .to_string(),
            "canary payload has trailing bytes: expected 96 bytes, received 97",
        ),
        (
            DecodeError::UnsupportedVersion { value: 9 }.to_string(),
            "unsupported canary version 9",
        ),
        (
            DecodeError::InvalidTag.to_string(),
            "canary authentication tag is invalid",
        ),
        (
            DecodeError::ZeroSequence.to_string(),
            "canary sequence must be nonzero",
        ),
        (
            DecodeError::UnexpectedRun.to_string(),
            "canary run identity is unexpected",
        ),
        (
            DecodeError::UnexpectedSourceAgent.to_string(),
            "canary source agent identity is unexpected",
        ),
        (
            DecodeError::UnexpectedDestinationAgent.to_string(),
            "canary destination agent identity is unexpected",
        ),
    ];
    for (actual, expected) in cases {
        assert_eq!(actual, expected);
    }
}

#[test]
fn policy_error_messages_keep_context() {
    let cases = [
        (
            KeyError::TooShort { length: 4, min: 32 }.to_string(),
            "secret key has 4 bytes; minimum is 32",
        ),
        (
            KeyError::TooLong {
                length: 65,
                max: 64,
            }
            .to_string(),
            "secret key has 65 bytes; maximum is 64",
        ),
        (
            KeyError::AgentKeyMismatch.to_string(),
            "agent relationship key does not belong to the source agent",
        ),
        (
            AgentIdError::ReservedZero.to_string(),
            "agent ID must not be all zeroes",
        ),
        (
            CanaryIdentityError::SameAgent.to_string(),
            "canary source and destination agents must differ",
        ),
        (
            CanaryError::ZeroSequence.to_string(),
            "canary sequence must be nonzero",
        ),
        (
            ReplayError::NonIncreasing {
                previous: 10,
                sequence: 9,
            }
            .to_string(),
            "canary sequence 9 is not greater than previously accepted 10",
        ),
        (
            ReplayError::IdentityLimit { max: 1024 }.to_string(),
            "replay guard identity limit of 1024 entries reached",
        ),
    ];
    for (actual, expected) in cases {
        assert_eq!(actual, expected);
    }
}
