use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr},
};

use l2_canary::{AgentKey, MIN_KEY_LEN, SessionKey, encode};
use l2_onpath::{
    AssessmentPlan, Canary, CanaryExpectation, CanaryIdentity, CheckKind, MAX_COMMITMENTS,
    MAX_STIMULI, NONCE_LEN, PathExpectation, PlanError, PlannedCanaryFrame, RunId, Stimulus,
    TxCommitment,
    neighbor::arp::{ArpScope, ValidatedArpAnnouncement},
};

use super::fixture;

fn proof(scope: ArpScope) -> Result<ValidatedArpAnnouncement, Box<dyn Error>> {
    let IpAddr::V4(subject) = scope.subject().binding().address() else {
        return Err("fixture requires IPv4".into());
    };
    let mut frame = fixture::announcement(scope.sender());
    fixture::overwrite(&mut frame, 28, &subject.octets())?;
    fixture::overwrite(&mut frame, 38, &subject.octets())?;
    Ok(ValidatedArpAnnouncement::from_frame(
        fixture::run_id()?,
        scope,
        &frame,
    )?)
}

fn plan(scope: ArpScope) -> Result<AssessmentPlan, Box<dyn Error>> {
    let mut plan = AssessmentPlan::from_run_id(fixture::run_id()?);
    let endpoints: [l2_onpath::ControlledEndpoint; 3] = fixture::roles()?.into();
    for endpoint in endpoints {
        plan.add_endpoint(endpoint)?;
    }
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    plan.add_stimulus(scope.stimulus())?;
    Ok(plan)
}

#[track_caller]
fn rejects_unchanged(
    plan: &mut AssessmentPlan,
    proof: &ValidatedArpAnnouncement,
    expected: PlanError,
) {
    let before = plan.clone();
    assert_eq!(plan.add_arp_announcement(*proof), Err(expected));
    assert_eq!(*plan, before, "rejected ARP proof changed the plan");
}

#[test]
fn admission() -> Result<(), Box<dyn Error>> {
    for scope in [fixture::control()?, fixture::conflict()?] {
        let mut plan = plan(scope)?;
        let proof = proof(scope)?;
        plan.add_arp_announcement(proof)?;
        assert_eq!(plan.arp_announcement(17), Some(&proof));
        assert_eq!(plan.commitment(17), Some(proof.commitment()));
        assert_eq!(
            plan.commitments().collect::<Vec<_>>(),
            vec![proof.commitment()]
        );
        assert_eq!(plan.arp_announcement(18), None);
    }
    Ok(())
}

#[test]
fn run_and_stimulus() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let mut plan = plan(scope)?;
    let wrong_run = ValidatedArpAnnouncement::from_frame(
        RunId::from_recorded([0x32; 16])?,
        scope,
        &fixture::announcement(scope.sender()),
    )?;
    rejects_unchanged(&mut plan, &wrong_run, PlanError::WrongRun);

    for (id, sequence) in [(8, 17), (7, 18)] {
        let stimulus = Stimulus::new(
            id,
            CheckKind::ArpSpoofSusceptibility,
            scope.sender().id(),
            sequence,
        )?;
        let other = ArpScope::new(stimulus, scope.sender(), scope.observer(), scope.subject())?;
        rejects_unchanged(
            &mut plan,
            &proof(other)?,
            PlanError::ArpScopeMismatch { sequence },
        );
    }
    let alternate = fixture::endpoint(4, Ipv4Addr::new(192, 0, 2, 40), 4, 4)?;
    plan.add_endpoint(alternate)?;
    let other_stimulus = Stimulus::new(7, CheckKind::ArpSpoofSusceptibility, alternate.id(), 17)?;
    let other = ArpScope::new(other_stimulus, alternate, scope.observer(), scope.subject())?;
    rejects_unchanged(
        &mut plan,
        &proof(other)?,
        PlanError::ArpScopeMismatch { sequence: 17 },
    );
    plan.add_arp_announcement(proof(scope)?)?;
    Ok(())
}

#[test]
fn role_validation() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    // Each identity field must match independently for every role
    for (role, id, address, mac, interface) in [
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
        let endpoint = fixture::endpoint(id, Ipv4Addr::new(192, 0, 2, address), mac, interface)?;
        let (sender, observer, subject) = match role {
            0 => (endpoint, scope.observer(), scope.subject()),
            1 => (scope.sender(), endpoint, scope.subject()),
            _ => (scope.sender(), scope.observer(), endpoint),
        };
        let changed = ArpScope::new(scope.stimulus(), sender, observer, subject)?;
        let mut plan = plan(scope)?;
        rejects_unchanged(
            &mut plan,
            &proof(changed)?,
            PlanError::ArpScopeMismatch { sequence: 17 },
        );
    }
    for missing in [scope.observer(), scope.subject()] {
        let mut plan = AssessmentPlan::from_run_id(fixture::run_id()?);
        for endpoint in [scope.sender(), scope.observer(), scope.subject()] {
            if endpoint != missing {
                plan.add_endpoint(endpoint)?;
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
fn cleanup_aliases() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let proof = proof(scope)?;
    let mut early_cleanup = AssessmentPlan::from_run_id(fixture::run_id()?);
    for endpoint in [scope.sender(), scope.observer(), scope.subject()] {
        early_cleanup.add_endpoint(endpoint)?;
    }
    early_cleanup.add_check(CheckKind::ArpSpoofSusceptibility)?;
    early_cleanup.add_cleanup_commitment(
        scope.sender().id(),
        scope.sender().family(),
        proof.commitment(),
    )?;
    early_cleanup.add_stimulus(scope.stimulus())?;
    rejects_unchanged(
        &mut early_cleanup,
        &proof,
        PlanError::DuplicateCommitment { sequence: 17 },
    );
    assert_eq!(early_cleanup.arp_announcement(17), None);

    let mut typed = plan(scope)?;
    typed.add_arp_announcement(proof)?;
    let before = typed.clone();
    assert_eq!(
        typed.add_cleanup_commitment(
            scope.sender().id(),
            scope.sender().family(),
            proof.commitment()
        ),
        Err(PlanError::DuplicateCommitment { sequence: 17 })
    );
    assert_eq!(typed, before);
    Ok(())
}

#[test]
fn capacity() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let proof = proof(scope)?;
    let mut plan = plan(scope)?;
    for id in 4..=64 {
        plan.add_endpoint(fixture::endpoint(
            id,
            Ipv4Addr::new(198, 51, 100, id),
            id,
            u32::from(id),
        )?)?;
    }
    let frame = fixture::announcement(scope.sender());
    let run = fixture::run_id()?;
    for id in 1..=u16::try_from(MAX_STIMULI)? {
        if id == scope.stimulus().id().get() {
            plan.add_commitment(proof.commitment())?;
        } else {
            let sequence = u64::from(id) + 200;
            plan.add_stimulus(Stimulus::new(
                id,
                CheckKind::ArpSpoofSusceptibility,
                scope.sender().id(),
                sequence,
            )?)?;
            plan.add_commitment(TxCommitment::from_frame_claim(
                run.into_bytes(),
                sequence,
                scope.sender().interface(),
                &frame,
            )?)?;
        }
    }
    let identity = CanaryIdentity::new(run, scope.sender().id(), scope.observer().id())?;
    let key = SessionKey::derive(
        &AgentKey::new(scope.sender().id(), &[9; MIN_KEY_LEN])?,
        &identity,
    )?;
    for index in 0..l2_onpath::MAX_CANARIES {
        let sequence = 1000 + u64::try_from(index)?;
        let canary = Canary::new(identity, sequence, [3; NONCE_LEN])?;
        plan.add_canary(CanaryExpectation::new(
            canary,
            PathExpectation::Blocked,
            scope.stimulus().id().get(),
        )?)?;
        let payload = encode(&canary, &key)?;
        let mut canary_frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 3];
        canary_frame.extend_from_slice(&l2_canary::ETHER_TYPE.to_be_bytes());
        canary_frame.extend_from_slice(&payload);
        let planned = PlannedCanaryFrame::from_canary(canary, &key, &canary_frame)?;
        plan.add_commitment(TxCommitment::from_planned_frame(
            &planned,
            scope.sender().interface(),
        ))?;
    }
    for (index, endpoint) in plan.endpoints().to_vec().into_iter().enumerate() {
        let sequence = 2000 + u64::try_from(index)?;
        let commitment = TxCommitment::from_frame_claim(
            run.into_bytes(),
            sequence,
            endpoint.interface(),
            &frame,
        )?;
        plan.add_cleanup_commitment(endpoint.id(), endpoint.family(), commitment)?;
    }
    assert_eq!(plan.commitments().count(), MAX_COMMITMENTS);
    rejects_unchanged(
        &mut plan,
        &proof,
        PlanError::CommitmentLimitExceeded {
            count: MAX_COMMITMENTS + 1,
            maximum: MAX_COMMITMENTS,
        },
    );
    assert_eq!(plan.arp_announcement(scope.stimulus().sequence()), None);
    Ok(())
}

#[test]
fn semantic_conflicts() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let proof = proof(scope)?;
    let mut typed = plan(scope)?;
    let alternate = fixture::endpoint(4, Ipv4Addr::new(192, 0, 2, 40), 4, 4)?;
    typed.add_endpoint(alternate)?;
    typed.add_arp_announcement(proof)?;
    rejects_unchanged(
        &mut typed,
        &proof,
        PlanError::DuplicateCommitment { sequence: 17 },
    );

    let other_scope = ArpScope::new(scope.stimulus(), scope.sender(), alternate, scope.subject())?;
    let other = ValidatedArpAnnouncement::from_frame(
        fixture::run_id()?,
        other_scope,
        &fixture::announcement(scope.sender()),
    )?;
    assert_eq!(proof.commitment(), other.commitment());
    rejects_unchanged(
        &mut typed,
        &other,
        PlanError::ConflictingCommitment { sequence: 17 },
    );
    let before = typed.clone();
    assert_eq!(
        typed.add_commitment(proof.commitment()),
        Err(PlanError::ConflictingCommitment { sequence: 17 })
    );
    assert_eq!(typed, before);
    assert_eq!(typed.arp_announcement(17), Some(&proof));

    let mut raw = plan(scope)?;
    raw.add_commitment(proof.commitment())?;
    rejects_unchanged(
        &mut raw,
        &proof,
        PlanError::ConflictingCommitment { sequence: 17 },
    );
    assert_eq!(raw.arp_announcement(17), None);
    Ok(())
}

#[test]
fn padding_conflicts() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let first = proof(scope)?;
    let mut frame = fixture::announcement(scope.sender());
    frame.resize(60, 0x55);
    let padded = ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &frame)?;
    assert_ne!(
        first.commitment().frame_hash(),
        padded.commitment().frame_hash()
    );
    let mut plan = plan(scope)?;
    plan.add_arp_announcement(first)?;
    rejects_unchanged(
        &mut plan,
        &padded,
        PlanError::ConflictingCommitment { sequence: 17 },
    );
    assert_eq!(plan.arp_announcement(17), Some(&first));
    Ok(())
}

#[test]
fn commitment_order() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let proof = proof(scope)?;
    let mut plan = plan(scope)?;
    let frame = fixture::announcement(scope.sender());
    let early = TxCommitment::from_frame_claim(
        fixture::run_id()?.into_bytes(),
        16,
        scope.sender().interface(),
        &frame,
    )?;
    let late = TxCommitment::from_frame_claim(
        fixture::run_id()?.into_bytes(),
        18,
        scope.observer().interface(),
        &frame,
    )?;
    plan.add_arp_announcement(proof)?;
    plan.add_cleanup_commitment(scope.sender().id(), scope.sender().family(), early)?;
    plan.add_cleanup_commitment(scope.observer().id(), scope.observer().family(), late)?;
    assert_eq!(
        plan.commitments().collect::<Vec<_>>(),
        vec![early, proof.commitment(), late]
    );
    assert_eq!(plan.commitment(17), Some(proof.commitment()));
    assert_eq!(plan.arp_announcement(16), None);
    assert_eq!(plan.arp_announcement(18), None);
    Ok(())
}
