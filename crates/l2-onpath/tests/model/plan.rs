use l2_canary::{AgentKey, MIN_KEY_LEN, SessionKey};
use l2_onpath::{
    AddressFamily, AssessmentPlan, CanaryExpectation, CheckKind, ID_LEN, MAX_CANARIES,
    MAX_ENDPOINTS, MAX_STIMULI, PathExpectation, PlanError, Stimulus, StimulusId,
};

use super::support::{TestResult, agent, canary, endpoint};

fn two_endpoint_plan(run: u8) -> TestResult<AssessmentPlan> {
    let mut plan = AssessmentPlan::for_replay([run; ID_LEN])?;
    plan.add_endpoint(endpoint(1, 1)?)?;
    plan.add_endpoint(endpoint(2, 2)?)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    plan.add_stimulus(Stimulus::new(
        1,
        CheckKind::ArpSpoofSusceptibility,
        agent(1)?,
        1,
    )?)?;
    Ok(plan)
}

#[test]
fn duplicate_checks_and_endpoint_limit_are_enforced() -> TestResult {
    let mut plan = AssessmentPlan::for_replay([1; ID_LEN])?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    assert_eq!(
        plan.add_check(CheckKind::ArpSpoofSusceptibility),
        Err(PlanError::DuplicateCheck {
            kind: CheckKind::ArpSpoofSusceptibility
        })
    );

    let mut full = AssessmentPlan::for_replay([4; ID_LEN])?;
    for value in 1..=MAX_ENDPOINTS {
        let v = u8::try_from(value)?;
        full.add_endpoint(endpoint(v, u32::from(v))?)?;
    }
    let over = u8::try_from(MAX_ENDPOINTS + 1)?;
    assert_eq!(
        full.add_endpoint(endpoint(over, u32::from(over))?),
        Err(PlanError::EndpointLimitExceeded {
            count: MAX_ENDPOINTS + 1,
            maximum: MAX_ENDPOINTS,
        })
    );
    Ok(())
}

#[test]
fn stimulus_limits_references_checked() -> TestResult {
    let mut plan = AssessmentPlan::for_replay([5; ID_LEN])?;
    plan.add_endpoint(endpoint(1, 1)?)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;

    assert_eq!(
        plan.add_stimulus(Stimulus::new(
            1,
            CheckKind::ArpSpoofSusceptibility,
            agent(9)?,
            1
        )?),
        Err(PlanError::UnknownEndpoint {
            endpoint: agent(9)?
        })
    );
    plan.add_stimulus(Stimulus::new(
        1,
        CheckKind::ArpSpoofSusceptibility,
        agent(1)?,
        1,
    )?)?;
    assert_eq!(
        plan.add_stimulus(Stimulus::new(
            1,
            CheckKind::ArpSpoofSusceptibility,
            agent(1)?,
            2
        )?),
        Err(PlanError::DuplicateStimulus {
            id: StimulusId::new(1)?
        })
    );
    assert_eq!(
        plan.add_stimulus(Stimulus::new(
            2,
            CheckKind::ArpSpoofSusceptibility,
            agent(1)?,
            1
        )?),
        Err(PlanError::DuplicateStimulusSequence { sequence: 1 })
    );

    let mut full = AssessmentPlan::for_replay([6; ID_LEN])?;
    full.add_endpoint(endpoint(1, 1)?)?;
    full.add_check(CheckKind::ArpSpoofSusceptibility)?;
    for value in 1..=MAX_STIMULI {
        let v = u16::try_from(value)?;
        full.add_stimulus(Stimulus::new(
            v,
            CheckKind::ArpSpoofSusceptibility,
            agent(1)?,
            u64::from(v),
        )?)?;
    }
    let extra = u16::try_from(MAX_STIMULI + 1)?;
    assert_eq!(
        full.add_stimulus(Stimulus::new(
            extra,
            CheckKind::ArpSpoofSusceptibility,
            agent(1)?,
            u64::from(extra)
        )?),
        Err(PlanError::StimulusLimitExceeded {
            count: MAX_STIMULI + 1,
            maximum: MAX_STIMULI,
        })
    );
    Ok(())
}

#[test]
fn canary_references_and_limit_are_checked() -> TestResult {
    let mut plan = two_endpoint_plan(7)?;
    let base = canary(7, 1, 2, 2, 1)?;
    plan.add_canary(CanaryExpectation::new(base, PathExpectation::Blocked, 1)?)?;

    for (src, dst, seq, nonce, stim, expected) in [
        (
            1,
            2,
            2,
            2,
            2,
            PlanError::UnknownStimulus {
                id: StimulusId::new(2)?,
            },
        ),
        (1, 2, 2, 1, 1, PlanError::DuplicateCanary),
        (
            2,
            1,
            3,
            5,
            1,
            PlanError::CanarySourceMismatch {
                expected: agent(1)?,
                actual: agent(2)?,
            },
        ),
        (
            9,
            2,
            2,
            3,
            1,
            PlanError::UnknownEndpoint {
                endpoint: agent(9)?,
            },
        ),
        (
            1,
            9,
            2,
            4,
            1,
            PlanError::UnknownEndpoint {
                endpoint: agent(9)?,
            },
        ),
    ] {
        let exp = CanaryExpectation::new(
            canary(7, src, dst, seq, nonce)?,
            PathExpectation::Blocked,
            stim,
        )?;
        assert_eq!(plan.add_canary(exp), Err(expected));
    }

    let mut full = two_endpoint_plan(8)?;
    for value in 1..=MAX_CANARIES {
        let c = canary(
            8,
            1,
            2,
            u64::try_from(value)? + 1,
            u8::try_from(value % 256)?,
        )?;
        full.add_canary(CanaryExpectation::new(c, PathExpectation::Blocked, 1)?)?;
    }
    assert_eq!(
        full.add_canary(CanaryExpectation::new(
            canary(8, 1, 2, 258, 7)?,
            PathExpectation::Blocked,
            1
        )?),
        Err(PlanError::CanaryLimitExceeded {
            count: MAX_CANARIES + 1,
            maximum: MAX_CANARIES,
        })
    );
    Ok(())
}

#[test]
fn accepted_canary_derives_session_key() -> TestResult {
    let mut plan = two_endpoint_plan(9)?;
    plan.add_stimulus(Stimulus::new(
        2,
        CheckKind::ArpSpoofSusceptibility,
        agent(2)?,
        4,
    )?)?;
    plan.add_canary(CanaryExpectation::new(
        canary(9, 1, 2, 2, 3)?,
        PathExpectation::Forwarded,
        1,
    )?)?;
    plan.add_canary(CanaryExpectation::new(
        canary(9, 2, 1, 3, 4)?,
        PathExpectation::Blocked,
        2,
    )?)?;

    for expectation in plan.canaries() {
        let c = expectation.canary();
        let agent_key = AgentKey::new(c.source_agent_id(), &[0x42; MIN_KEY_LEN])?;
        assert!(SessionKey::derive(&agent_key, &c.identity()).is_ok());
    }
    Ok(())
}

#[test]
fn plan_new_and_validation_rejects_duplicates_unknown_checks_and_wrong_family() -> TestResult {
    let generated = AssessmentPlan::new()?;
    assert_ne!(*generated.run_id(), [0; ID_LEN]);

    let mut plan = AssessmentPlan::for_replay([0x0a; ID_LEN])?;
    let ep = endpoint(1, 1)?;
    plan.add_endpoint(ep)?;
    assert_eq!(
        plan.add_endpoint(ep),
        Err(PlanError::DuplicateEndpoint {
            endpoint: ep.id(),
            family: AddressFamily::Ipv4,
        })
    );
    assert_eq!(
        plan.add_stimulus(Stimulus::new(
            1,
            CheckKind::ArpSpoofSusceptibility,
            ep.id(),
            1
        )?),
        Err(PlanError::UnknownCheck {
            kind: CheckKind::ArpSpoofSusceptibility
        })
    );
    plan.add_check(CheckKind::NdpSpoofSusceptibility)?;
    assert_eq!(
        plan.add_stimulus(Stimulus::new(
            1,
            CheckKind::NdpSpoofSusceptibility,
            ep.id(),
            1
        )?),
        Err(PlanError::WrongFamily {
            check: CheckKind::NdpSpoofSusceptibility,
            family: AddressFamily::Ipv4,
        })
    );

    let mut run_plan = two_endpoint_plan(0x0b)?;
    assert_eq!(
        run_plan.add_canary(CanaryExpectation::new(
            canary(0x0c, 1, 2, 2, 1)?,
            PathExpectation::Blocked,
            1,
        )?),
        Err(PlanError::WrongRun)
    );
    Ok(())
}
