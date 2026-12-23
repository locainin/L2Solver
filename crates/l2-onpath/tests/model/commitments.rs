use l2_onpath::{
    AddressFamily, CanaryExpectation, CheckKind, ID_LEN, MAX_CANARIES, MAX_COMMITMENTS,
    MAX_ENDPOINTS, MAX_STIMULI, PathExpectation, PlanError, Stimulus, TxCommitment,
};

use super::support::{
    RUN, TestResult, agent, base_plan, canary, canary_commitment, endpoint, frame_commitment, iface,
};

#[test]
fn commitment_validation_rejects_bad_scope_duplicates_and_mismatches() -> TestResult {
    let mut plan = base_plan()?;
    let c_canary = canary(0x31, 1, 2, 12, 7)?;
    for (commitment, expected) in [
        (
            frame_commitment(RUN, 99, 1, iface(3)?)?,
            PlanError::UnknownCommitmentSequence { sequence: 99 },
        ),
        (
            frame_commitment([8; ID_LEN], 11, 1, iface(3)?)?,
            PlanError::WrongRun,
        ),
        (
            frame_commitment(RUN, 12, 3, iface(3)?)?,
            PlanError::CommitmentCanaryMismatch { sequence: 12 },
        ),
        (
            canary_commitment(c_canary, iface(99)?)?,
            PlanError::CommitmentInterfaceMismatch { sequence: 12 },
        ),
        (
            frame_commitment(RUN, 11, 1, iface(99)?)?,
            PlanError::CommitmentInterfaceMismatch { sequence: 11 },
        ),
    ] {
        assert_eq!(plan.add_commitment(commitment), Err(expected));
    }
    assert!(plan.commitment(11).is_none());
    assert!(plan.commitment(12).is_none());

    let stim = frame_commitment(RUN, 11, 1, iface(3)?)?;
    plan.add_commitment(stim)?;
    assert_eq!(
        plan.add_commitment(stim),
        Err(PlanError::DuplicateCommitment { sequence: 11 })
    );
    assert_eq!(
        plan.add_commitment(frame_commitment(RUN, 11, 2, iface(3)?)?),
        Err(PlanError::ConflictingCommitment { sequence: 11 })
    );
    Ok(())
}

#[test]
fn commitment_covers_stimulus_canary_and_cleanup_in_global_order() -> TestResult {
    let mut plan = base_plan()?;
    let stim = frame_commitment(RUN, 11, 1, iface(3)?)?;
    let can = canary_commitment(canary(0x31, 1, 2, 12, 7)?, iface(3)?)?;
    plan.add_commitment(stim)?;
    plan.add_commitment(can)?;
    assert_eq!(
        (
            plan.commitment(11),
            plan.commitment(12),
            plan.commitments().count()
        ),
        (Some(stim), Some(can), 2)
    );
    assert_eq!(MAX_COMMITMENTS, MAX_STIMULI + MAX_CANARIES + MAX_ENDPOINTS);

    let (first, second) = (endpoint(1, 3)?, endpoint(2, 4)?);
    let c1 = frame_commitment(RUN, 10, 0x70, first.interface())?;
    let c2 = frame_commitment(RUN, 13, 0x70, second.interface())?;
    plan.add_cleanup_commitment(first.id(), first.family(), c1)?;
    plan.add_cleanup_commitment(second.id(), second.family(), c2)?;

    assert_eq!(
        plan.cleanup_commitment(first.id(), first.family()),
        Some(c1)
    );
    assert_eq!(
        plan.cleanup_commitment(second.id(), second.family()),
        Some(c2)
    );
    assert_eq!(
        (plan.commitment(10), plan.commitment(13)),
        (Some(c1), Some(c2))
    );
    assert_eq!(
        plan.commitments()
            .map(TxCommitment::sequence)
            .collect::<Vec<_>>(),
        [10, 11, 12, 13]
    );
    Ok(())
}

#[test]
fn cleanup_commitments_reject_wrong_interface_and_reused_sequences() -> TestResult {
    let mut plan = base_plan()?;
    let first = endpoint(1, 3)?;
    for (commitment, expected) in [
        (
            frame_commitment(RUN, 13, 0x70, iface(99)?)?,
            PlanError::CommitmentInterfaceMismatch { sequence: 13 },
        ),
        (
            frame_commitment(RUN, 11, 0x70, first.interface())?,
            PlanError::DuplicateCommitment { sequence: 11 },
        ),
        (
            frame_commitment([8; ID_LEN], 13, 0x70, first.interface())?,
            PlanError::WrongRun,
        ),
        (
            canary_commitment(canary(0x31, 1, 2, 13, 7)?, first.interface())?,
            PlanError::UnexpectedCanaryCommitment { sequence: 13 },
        ),
    ] {
        assert_eq!(
            plan.add_cleanup_commitment(first.id(), first.family(), commitment),
            Err(expected)
        );
    }
    assert_eq!(
        plan.add_cleanup_commitment(
            agent(9)?,
            AddressFamily::Ipv4,
            frame_commitment(RUN, 14, 0x70, first.interface())?,
        ),
        Err(PlanError::UnknownEndpoint {
            endpoint: agent(9)?,
        })
    );
    // A canary-bearing commitment cannot be attached to a stimulus sequence
    assert_eq!(
        plan.add_commitment(canary_commitment(
            canary(0x31, 1, 2, 11, 7)?,
            first.interface()
        )?),
        Err(PlanError::UnexpectedCanaryCommitment { sequence: 11 })
    );
    plan.add_cleanup_commitment(
        first.id(),
        first.family(),
        frame_commitment(RUN, 15, 0x70, first.interface())?,
    )?;
    assert_eq!(
        plan.add_cleanup_commitment(
            first.id(),
            first.family(),
            frame_commitment(RUN, 16, 0x70, first.interface())?,
        ),
        Err(PlanError::DuplicateCleanupCommitment {
            endpoint: first.id(),
            family: first.family(),
        })
    );
    Ok(())
}

#[test]
fn transmit_sequences_are_globally_unique() -> TestResult {
    let mut plan = base_plan()?;
    assert_eq!(
        plan.add_stimulus(Stimulus::new(
            2,
            CheckKind::ArpSpoofSusceptibility,
            agent(1)?,
            12
        )?),
        Err(PlanError::DuplicateTransmitSequence { sequence: 12 })
    );
    plan.add_stimulus(Stimulus::new(
        2,
        CheckKind::ArpSpoofSusceptibility,
        agent(2)?,
        13,
    )?)?;

    // Sequence uniqueness applies across directions, identities, and nonce material
    for (src, dst, seq, nonce, stim_id, expected) in [
        (1, 2, 11, 8, 1, 11),
        (1, 2, 12, 9, 1, 12),
        (2, 1, 12, 10, 2, 12),
    ] {
        let exp = CanaryExpectation::new(
            canary(0x31, src, dst, seq, nonce)?,
            PathExpectation::Blocked,
            stim_id,
        )?;
        assert_eq!(
            plan.add_canary(exp),
            Err(PlanError::DuplicateTransmitSequence { sequence: expected })
        );
    }
    Ok(())
}
