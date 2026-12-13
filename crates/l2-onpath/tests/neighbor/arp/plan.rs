use std::net::Ipv4Addr;

use l2_canary::{AgentKey, MIN_KEY_LEN, SessionKey, encode};
use l2_onpath::{
    AssessmentPlan, Canary, CanaryExpectation, CanaryIdentity, CheckKind, MAX_CANARIES,
    MAX_COMMITMENTS, MAX_STIMULI, NONCE_LEN, PathExpectation, PlanError, PlannedCanaryFrame, RunId,
    Stimulus, TxCommitment,
    neighbor::arp::{ArpScope, ValidatedArpAnnouncement},
};

use super::fixture::{self, TestResult, base_plan, proof};

#[track_caller]
fn rejects_unchanged(
    plan: &mut AssessmentPlan,
    item: &ValidatedArpAnnouncement,
    expected: PlanError,
) {
    let before = plan.clone();
    assert_eq!(plan.add_arp_announcement(*item), Err(expected));
    assert_eq!(*plan, before, "rejected ARP proof changed the plan");
}

#[test]
fn admission_and_commitment_order() -> TestResult {
    for scope in [fixture::control()?, fixture::conflict()?] {
        let mut plan = base_plan(scope)?;
        let item = proof(scope)?;
        plan.add_arp_announcement(item)?;
        assert_eq!(
            (plan.arp_announcement(17), plan.arp_announcement(18)),
            (Some(&item), None)
        );
        assert_eq!(plan.commitment(17), Some(item.commitment()));
        assert_eq!(plan.commitments().collect::<Vec<_>>(), [item.commitment()]);
    }

    let scope = fixture::conflict()?;
    let item = proof(scope)?;
    let mut plan = base_plan(scope)?;
    let frame = fixture::announcement(scope.sender());
    let run = fixture::run_id()?.into_bytes();
    let early = TxCommitment::from_frame_claim(run, 16, scope.sender().interface(), &frame)?;
    let late = TxCommitment::from_frame_claim(run, 18, scope.observer().interface(), &frame)?;
    plan.add_arp_announcement(item)?;
    plan.add_cleanup_commitment(scope.sender().id(), scope.sender().family(), early)?;
    plan.add_cleanup_commitment(scope.observer().id(), scope.observer().family(), late)?;
    assert_eq!(
        plan.commitments().collect::<Vec<_>>(),
        [early, item.commitment(), late]
    );
    assert_eq!(
        (plan.arp_announcement(16), plan.arp_announcement(18)),
        (None, None)
    );
    Ok(())
}

#[test]
fn run_and_stimulus() -> TestResult {
    let scope = fixture::conflict()?;
    let mut plan = base_plan(scope)?;
    let wrong_run = ValidatedArpAnnouncement::from_frame(
        RunId::from_recorded([0x32; 16])?,
        scope,
        &fixture::announcement(scope.sender()),
    )?;
    rejects_unchanged(&mut plan, &wrong_run, PlanError::WrongRun);

    for (id, seq) in [(8, 17), (7, 18)] {
        let stim = Stimulus::new(
            id,
            CheckKind::ArpSpoofSusceptibility,
            scope.sender().id(),
            seq,
        )?;
        let other = ArpScope::new(stim, scope.sender(), scope.observer(), scope.subject())?;
        rejects_unchanged(
            &mut plan,
            &proof(other)?,
            PlanError::ArpScopeMismatch { sequence: seq },
        );
    }
    let alt = fixture::endpoint(4, Ipv4Addr::new(192, 0, 2, 40), 4, 4)?;
    plan.add_endpoint(alt)?;
    let alt_stim = Stimulus::new(7, CheckKind::ArpSpoofSusceptibility, alt.id(), 17)?;
    let other = ArpScope::new(alt_stim, alt, scope.observer(), scope.subject())?;
    rejects_unchanged(
        &mut plan,
        &proof(other)?,
        PlanError::ArpScopeMismatch { sequence: 17 },
    );
    plan.add_arp_announcement(proof(scope)?)?;
    Ok(())
}

#[test]
fn role_validation() -> TestResult {
    let scope = fixture::conflict()?;
    for (role, id, addr, mac, ifindex) in [
        (0, 3, 67, 3, 3),
        (0, 3, 66, 30, 3),
        (0, 3, 66, 3, 30),
        (1, 1, 11, 1, 1),
        (1, 1, 10, 10, 1),
        (1, 1, 10, 1, 10),
        (2, 2, 5, 2, 2),
        (2, 2, 1, 20, 2),
        (2, 2, 1, 2, 20),
    ] {
        let ep = fixture::endpoint(id, Ipv4Addr::new(192, 0, 2, addr), mac, ifindex)?;
        let (s, o, sub) = match role {
            0 => (ep, scope.observer(), scope.subject()),
            1 => (scope.sender(), ep, scope.subject()),
            _ => (scope.sender(), scope.observer(), ep),
        };
        let mut plan = base_plan(scope)?;
        rejects_unchanged(
            &mut plan,
            &proof(ArpScope::new(scope.stimulus(), s, o, sub)?)?,
            PlanError::ArpScopeMismatch { sequence: 17 },
        );
    }
    for missing in [scope.observer(), scope.subject()] {
        let mut plan = AssessmentPlan::from_run_id(fixture::run_id()?);
        for ep in [scope.sender(), scope.observer(), scope.subject()] {
            if ep != missing {
                plan.add_endpoint(ep)?;
            }
        }
        plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
        plan.add_stimulus(scope.stimulus())?;
        rejects_unchanged(
            &mut plan,
            &proof(scope)?,
            PlanError::UnknownEndpoint {
                endpoint: missing.id(),
            },
        );
        plan.add_endpoint(missing)?;
        plan.add_arp_announcement(proof(scope)?)?;
    }
    Ok(())
}

#[test]
fn cleanup_aliases_and_semantic_or_padding_conflicts() -> TestResult {
    let scope = fixture::conflict()?;
    let item = proof(scope)?;
    let mut early_cleanup = AssessmentPlan::from_run_id(fixture::run_id()?);
    for ep in [scope.sender(), scope.observer(), scope.subject()] {
        early_cleanup.add_endpoint(ep)?;
    }
    early_cleanup.add_check(CheckKind::ArpSpoofSusceptibility)?;
    early_cleanup.add_cleanup_commitment(
        scope.sender().id(),
        scope.sender().family(),
        item.commitment(),
    )?;
    early_cleanup.add_stimulus(scope.stimulus())?;
    rejects_unchanged(
        &mut early_cleanup,
        &item,
        PlanError::DuplicateCommitment { sequence: 17 },
    );
    assert_eq!(early_cleanup.arp_announcement(17), None);

    let mut typed = base_plan(scope)?;
    let alt = fixture::endpoint(4, Ipv4Addr::new(192, 0, 2, 40), 4, 4)?;
    typed.add_endpoint(alt)?;
    typed.add_arp_announcement(item)?;
    let before = typed.clone();
    assert_eq!(
        typed.add_cleanup_commitment(
            scope.sender().id(),
            scope.sender().family(),
            item.commitment()
        ),
        Err(PlanError::DuplicateCommitment { sequence: 17 })
    );
    assert_eq!(typed, before);
    rejects_unchanged(
        &mut typed,
        &item,
        PlanError::DuplicateCommitment { sequence: 17 },
    );

    let other_scope = ArpScope::new(scope.stimulus(), scope.sender(), alt, scope.subject())?;
    let other = ValidatedArpAnnouncement::from_frame(
        fixture::run_id()?,
        other_scope,
        &fixture::announcement(scope.sender()),
    )?;
    assert_eq!(item.commitment(), other.commitment());
    rejects_unchanged(
        &mut typed,
        &other,
        PlanError::ConflictingCommitment { sequence: 17 },
    );
    assert_eq!(
        typed.add_commitment(item.commitment()),
        Err(PlanError::ConflictingCommitment { sequence: 17 })
    );
    assert_eq!((&typed, typed.arp_announcement(17)), (&before, Some(&item)));

    let mut raw = base_plan(scope)?;
    raw.add_commitment(item.commitment())?;
    rejects_unchanged(
        &mut raw,
        &item,
        PlanError::ConflictingCommitment { sequence: 17 },
    );
    assert_eq!(raw.arp_announcement(17), None);

    let mut frame = fixture::announcement(scope.sender());
    frame.resize(60, 0x55);
    let padded = ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &frame)?;
    assert_ne!(
        item.commitment().frame_hash(),
        padded.commitment().frame_hash()
    );
    let mut padded_plan = base_plan(scope)?;
    padded_plan.add_arp_announcement(item)?;
    rejects_unchanged(
        &mut padded_plan,
        &padded,
        PlanError::ConflictingCommitment { sequence: 17 },
    );
    assert_eq!(padded_plan.arp_announcement(17), Some(&item));
    Ok(())
}

fn fill_canaries(plan: &mut AssessmentPlan, run: RunId, scope: ArpScope) -> TestResult {
    let identity = CanaryIdentity::new(run, scope.sender().id(), scope.observer().id())?;
    let key = SessionKey::derive(
        &AgentKey::new(scope.sender().id(), &[9; MIN_KEY_LEN])?,
        &identity,
    )?;
    for index in 0..MAX_CANARIES {
        let canary = Canary::new(identity, 1000 + u64::try_from(index)?, [3; NONCE_LEN])?;
        plan.add_canary(CanaryExpectation::new(
            canary,
            PathExpectation::Blocked,
            scope.stimulus().id().get(),
        )?)?;
        let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 3];
        frame.extend_from_slice(&l2_canary::ETHER_TYPE.to_be_bytes());
        frame.extend_from_slice(&encode(&canary, &key)?);
        let planned = PlannedCanaryFrame::from_canary(canary, &key, &frame)?;
        plan.add_commitment(TxCommitment::from_planned_frame(
            &planned,
            scope.sender().interface(),
        ))?;
    }
    Ok(())
}

#[test]
fn capacity() -> TestResult {
    let scope = fixture::conflict()?;
    let item = proof(scope)?;
    let mut plan = base_plan(scope)?;
    let run = fixture::run_id()?;
    let frame = fixture::announcement(scope.sender());
    for id in 4..=64 {
        plan.add_endpoint(fixture::endpoint(
            id,
            Ipv4Addr::new(198, 51, 100, id),
            id,
            u32::from(id),
        )?)?;
    }
    for id in 1..=u16::try_from(MAX_STIMULI)? {
        if id == scope.stimulus().id().get() {
            plan.add_commitment(item.commitment())?;
        } else {
            let seq = u64::from(id) + 200;
            plan.add_stimulus(Stimulus::new(
                id,
                CheckKind::ArpSpoofSusceptibility,
                scope.sender().id(),
                seq,
            )?)?;
            plan.add_commitment(TxCommitment::from_frame_claim(
                run.into_bytes(),
                seq,
                scope.sender().interface(),
                &frame,
            )?)?;
        }
    }
    fill_canaries(&mut plan, run, scope)?;
    for (index, ep) in plan.endpoints().to_vec().into_iter().enumerate() {
        let commitment = TxCommitment::from_frame_claim(
            run.into_bytes(),
            2000 + u64::try_from(index)?,
            ep.interface(),
            &frame,
        )?;
        plan.add_cleanup_commitment(ep.id(), ep.family(), commitment)?;
    }
    assert_eq!(plan.commitments().count(), MAX_COMMITMENTS);
    rejects_unchanged(
        &mut plan,
        &item,
        PlanError::CommitmentLimitExceeded {
            count: MAX_COMMITMENTS + 1,
            maximum: MAX_COMMITMENTS,
        },
    );
    assert_eq!(plan.arp_announcement(scope.stimulus().sequence()), None);
    Ok(())
}
