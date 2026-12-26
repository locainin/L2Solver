use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    ReceiveEvent,
    vxlan::{VxlanAuthenticatedStep, VxlanCanaryStep, VxlanEndpoint, VxlanOutcome, VxlanProbe},
};
use l2_canary::{AgentId, Canary, CanaryIdentity, RunId};
use l2_core::MacAddress;

use super::fixture::{Fixture, fresh_nonce, recompute_ipv4_udp};
use crate::support;

#[test]
fn vxlan_endpoint_validation() -> Result<(), Box<dyn Error>> {
    use l2_active::vxlan::VxlanProbeError;
    use std::net::Ipv4Addr;

    let f = Fixture::new()?;
    let c1 = Canary::new(f.identity, 1, fresh_nonce(1))?;
    let c2 = Canary::new(f.identity, 2, fresh_nonce(2))?;

    for bad_ip in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert!(matches!(
            VxlanEndpoint::new(f.source_a.mac(), bad_ip),
            Err(VxlanProbeError::InvalidEndpoint)
        ));
    }

    assert!(matches!(
        VxlanProbe::new_single(
            f.source_a,
            f.remote,
            100,
            f.inner_src,
            f.inner_src,
            &c1,
            &f.key,
            f.limits,
        ),
        Err(VxlanProbeError::InvalidInnerIdentity)
    ));

    let same_mac = VxlanEndpoint::new(f.source_a.mac(), Ipv4Addr::new(192, 0, 2, 99))?;
    let same_ip = VxlanEndpoint::new(MacAddress::new([2, 0, 0, 0, 0, 99])?, f.source_a.ip())?;
    for alias in [same_mac, same_ip] {
        assert!(matches!(
            VxlanProbe::new_single(
                f.source_a,
                alias,
                100,
                f.inner_src,
                f.inner_dst,
                &c1,
                &f.key,
                f.limits,
            ),
            Err(VxlanProbeError::EndpointLoop)
        ));
        assert!(matches!(
            VxlanProbe::new_mobility(
                &[
                    VxlanCanaryStep::new(f.source_a, c1),
                    VxlanCanaryStep::new(alias, c2),
                ],
                f.remote,
                100,
                f.inner_src,
                f.inner_dst,
                &f.key,
                Duration::from_millis(20),
                f.limits,
            ),
            Err(VxlanProbeError::DuplicateVtep)
        ));
    }
    Ok(())
}

#[test]
fn vxlan_schedule_validation() -> Result<(), Box<dyn Error>> {
    use l2_active::vxlan::VxlanProbeError;

    let f = Fixture::new()?;
    let c1 = Canary::new(f.identity, 1, fresh_nonce(3))?;
    let c2 = Canary::new(f.identity, 2, fresh_nonce(4))?;
    let other_id = CanaryIdentity::new(
        RunId::from_recorded([0x99; 16])?,
        AgentId::new([0x22; 16])?,
        AgentId::new([0x33; 16])?,
    )?;
    let other_canary = Canary::new(other_id, 2, fresh_nonce(5))?;

    assert!(matches!(
        VxlanProbe::new_mobility(
            &[
                VxlanCanaryStep::new(f.source_a, c1),
                VxlanCanaryStep::new(f.source_b, other_canary),
            ],
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            &f.key,
            Duration::from_millis(20),
            f.limits,
        ),
        Err(VxlanProbeError::InvalidSequence)
    ));
    assert!(matches!(
        VxlanProbe::new_mobility(
            &[
                VxlanCanaryStep::new(f.source_a, c1),
                VxlanCanaryStep::new(f.source_b, c2),
            ],
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            &f.key,
            Duration::from_secs(1),
            f.limits,
        ),
        Err(VxlanProbeError::ScheduleExceedsTimeout)
    ));
    assert!(matches!(
        VxlanProbe::from_authenticated_steps(
            &[],
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            Duration::ZERO,
            f.limits,
        ),
        Err(VxlanProbeError::InvalidStepCount)
    ));
    let single_step: Vec<VxlanAuthenticatedStep> = f
        .single(f.source_a, f.remote, 100, &c1)?
        .authenticated_steps()
        .collect();
    assert!(matches!(
        VxlanProbe::from_authenticated_steps(
            &single_step,
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            Duration::from_millis(10),
            f.limits,
        ),
        Err(VxlanProbeError::InvalidInterval)
    ));
    assert!(matches!(
        VxlanAuthenticatedStep::new(f.source_a, [0; l2_canary::WIRE_LEN]),
        Err(VxlanProbeError::InvalidPayload)
    ));
    let first_step = single_step.first().ok_or("missing authenticated step")?;
    assert!(!format!("{first_step:?}").contains("payload"));
    Ok(())
}

fn mutated_vxlan_replies(
    f: &Fixture,
    valid_reply: &[u8],
    c1: &Canary,
) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let mut zero_csum = valid_reply.to_vec();
    zero_csum
        .get_mut(40..42)
        .ok_or("udp checksum")?
        .copy_from_slice(&[0, 0]);

    let mut bad_rsv = valid_reply.to_vec();
    *bad_rsv.get_mut(43).ok_or("vxlan reserved")? = 1;
    recompute_ipv4_udp(&mut bad_rsv)?;

    let mut bad_flags = valid_reply.to_vec();
    *bad_flags.get_mut(42).ok_or("vxlan flags")? = 0;
    recompute_ipv4_udp(&mut bad_flags)?;

    let mut fragmented = valid_reply.to_vec();
    *fragmented.get_mut(20).ok_or("ip flags")? |= 0x20;
    recompute_ipv4_udp(&mut fragmented)?;

    let wrong_vni = VxlanProbe::new_single(
        f.remote,
        f.source_a,
        7001,
        f.inner_dst,
        f.inner_src,
        c1,
        &f.key,
        f.limits,
    )?
    .frame()
    .to_vec();

    let mut bad_hmac = valid_reply.to_vec();
    *bad_hmac.last_mut().ok_or("last byte")? ^= 0xff;
    recompute_ipv4_udp(&mut bad_hmac)?;

    let mut different_nonce = c1.nonce();
    if let Some(first) = different_nonce.first_mut() {
        *first ^= 0xff;
    }
    let wrong_nonce = VxlanProbe::new_single(
        f.remote,
        f.source_a,
        7000,
        f.inner_dst,
        f.inner_src,
        &Canary::new(f.identity, 1, different_nonce)?,
        &f.key,
        f.limits,
    )?
    .frame()
    .to_vec();

    Ok(vec![
        zero_csum,
        bad_rsv,
        bad_flags,
        fragmented,
        wrong_vni,
        bad_hmac,
        wrong_nonce,
    ])
}

#[test]
fn vxlan_envelope_decoding() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let c1 = Canary::new(f.identity, 1, fresh_nonce(6))?;
    let c2 = Canary::new(f.identity, 2, fresh_nonce(7))?;
    let mobility = VxlanProbe::new_mobility(
        &[
            VxlanCanaryStep::new(f.source_a, c1),
            VxlanCanaryStep::new(f.source_b, c2),
        ],
        f.remote,
        7000,
        f.inner_src,
        f.inner_dst,
        &f.key,
        Duration::from_millis(20),
        f.limits,
    )?;

    let valid_reply = VxlanProbe::new_single(
        f.remote,
        f.source_a,
        7000,
        f.inner_dst,
        f.inner_src,
        &c1,
        &f.key,
        f.limits,
    )?
    .frame()
    .to_vec();

    let mut events = Vec::new();
    for frame in mutated_vxlan_replies(&f, &valid_reply, &c1)? {
        let len = u32::try_from(frame.len())?;
        events.push(ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?));
    }
    let valid_len = u32::try_from(valid_reply.len())?;
    events.push(ReceiveEvent::Frame(support::captured(
        valid_reply.clone(),
        Some(support::identity()?),
        valid_len,
    )?));
    events.push(ReceiveEvent::Frame(support::captured(
        valid_reply,
        Some(support::identity()?),
        valid_len,
    )?));
    events.push(ReceiveEvent::TimedOut);

    let mut link = support::Link::new(events, Some(0))?;
    let report = mobility.run(&mut link, &f.key, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.outcome(), VxlanOutcome::AuthenticatedInjectionReturn);
    assert_eq!(report.unmatched_packets(), 5);
    assert_eq!(report.invalid_canary_frames(), 2);

    let mut empty_link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let empty_report = mobility.run(&mut empty_link, &f.key, &AtomicBool::new(false))?;
    assert_eq!(empty_report.outcome(), VxlanOutcome::Inconclusive);
    Ok(())
}
