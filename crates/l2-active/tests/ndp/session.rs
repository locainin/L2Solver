use std::{error::Error, sync::atomic::AtomicBool, time::Instant};

use l2_active::{ActiveLink, Limits, NdpProbe, NdpReport, NeighborStatus, RunSummary, StopReason};
use l2_onpath::MacAddress;

use crate::{
    fixture::{LOCAL_MAC, OTHER_MAC, REMOTE_MAC, RESPONSE, event, fix_checksum, probe, with_mac},
    probe_invariants::ProbeHarness,
    support::Link,
};

#[test]
fn observed_advertisement_retains_actual_frame_and_distinct_mac_claims()
-> Result<(), Box<dyn Error>> {
    let first = RESPONSE.to_vec();
    let second = with_mac(OTHER_MAC)?;
    let mut link = Link::new(vec![event(first.clone())?, event(second)?], Some(0))?;
    let report = probe(Some(REMOTE_MAC), 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::UnexpectedIdentity);
    assert!(report.has_conflicting_identities());
    assert_eq!(report.observations().len(), 2);
    let observation = report.observations().first().ok_or("missing observation")?;
    assert_eq!(observation.mac(), MacAddress::new(REMOTE_MAC)?);
    assert_eq!(observation.frame().bytes(), first);
    assert_eq!(report.summary().received_packets(), 2);
    assert_eq!(report.summary().sent_packets(), 1);
    Ok(())
}

#[test]
fn ndp_status_distinguishes_expected_mismatch_from_unconfigured_conflict()
-> Result<(), Box<dyn Error>> {
    for (expected, status) in [
        (Some(REMOTE_MAC), NeighborStatus::UnexpectedIdentity),
        (None, NeighborStatus::Observed),
    ] {
        for claims in [[REMOTE_MAC, OTHER_MAC], [OTHER_MAC, REMOTE_MAC]] {
            let events = claims
                .into_iter()
                .map(|mac| event(with_mac(mac)?))
                .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
            let mut link = Link::new(events, Some(0))?;
            let report = probe(expected, 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
            assert_eq!(report.status(), status);
            assert!(report.has_conflicting_identities());
        }
    }
    Ok(())
}

#[test]
fn malformed_unrelated_or_unsupported_advertisements_are_counted_but_not_accepted()
-> Result<(), Box<dyn Error>> {
    let mut cases = Vec::new();
    for (offset, value, checksum) in [
        (14, 0x40, false), // wrong IP version
        (20, 44, false),   // fragment header
        (20, 0, false),    // unsupported extension header
        (21, 254, false),  // off-link hop limit
        (55, 1, true),     // ICMP code
        (56, 0, false),    // checksum
        (58, 0, true),     // unsolicited advertisement
        (77, 3, true),     // different target address
        (79, 0, true),     // zero-length option
        (11, 7, false),    // Ethernet source differs from option
    ] {
        let mut frame = RESPONSE.to_vec();
        *frame.get_mut(offset).ok_or("missing fixture field")? = value;
        if checksum {
            fix_checksum(&mut frame)?;
        }
        cases.push(event(frame)?);
    }
    let count = u32::try_from(cases.len())?;
    let mut link = Link::new(cases, Some(0))?;
    let report = probe(None, 32, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert!(report.observations().is_empty());
    assert_eq!(report.summary().received_packets(), count);
    assert_eq!(report.unmatched_packets(), count);
    Ok(())
}

#[test]
fn in_band_vlan_tag_is_not_accepted_as_an_untagged_reply() -> Result<(), Box<dyn Error>> {
    let mut tagged = Vec::new();
    tagged.extend_from_slice(RESPONSE.get(..12).ok_or("missing Ethernet addresses")?);
    tagged.extend_from_slice(&[0x81, 0, 0, 10]);
    tagged.extend_from_slice(RESPONSE.get(12..).ok_or("missing IPv6 payload")?);
    let mut link = Link::new(vec![event(tagged)?], Some(0))?;
    let report = probe(None, 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert_eq!(report.unmatched_packets(), 1);
    Ok(())
}

#[test]
fn advertisement_to_another_ethernet_destination_is_unmatched() -> Result<(), Box<dyn Error>> {
    let mut frame = RESPONSE.to_vec();
    *frame.get_mut(5).ok_or("missing destination")? = 7;
    let mut link = Link::new(vec![event(frame)?], Some(0))?;
    let report = probe(None, 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert_eq!(report.unmatched_packets(), 1);
    Ok(())
}

#[test]
fn every_truncated_packet_prefix_is_ignored_without_panicking() -> Result<(), Box<dyn Error>> {
    let mut events = Vec::new();
    for end in 0..RESPONSE.len() {
        let bytes = RESPONSE
            .get(..end)
            .ok_or("invalid fixture prefix")?
            .to_vec();
        events.push(event(bytes)?);
    }
    let count = u32::try_from(events.len())?;
    let mut link = Link::new(events, Some(0))?;
    let report = probe(None, 100, 8192)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert_eq!(report.summary().received_packets(), count);
    assert_eq!(report.unmatched_packets(), count);
    Ok(())
}

#[test]
fn duplicate_or_invalid_target_options_do_not_create_a_claim() -> Result<(), Box<dyn Error>> {
    let mut duplicate = RESPONSE.to_vec();
    duplicate.extend_from_slice(RESPONSE.get(78..86).ok_or("missing option")?);
    duplicate
        .get_mut(18..20)
        .ok_or("missing IPv6 length")?
        .copy_from_slice(&40_u16.to_be_bytes());
    fix_checksum(&mut duplicate)?;

    let mut oversized = RESPONSE.to_vec();
    *oversized.get_mut(79).ok_or("missing option length")? = 2;
    oversized.extend_from_slice(&[0; 8]);
    oversized
        .get_mut(18..20)
        .ok_or("missing IPv6 length")?
        .copy_from_slice(&40_u16.to_be_bytes());
    fix_checksum(&mut oversized)?;

    let mut absent = RESPONSE.get(..78).ok_or("missing header")?.to_vec();
    absent
        .get_mut(18..20)
        .ok_or("missing IPv6 length")?
        .copy_from_slice(&24_u16.to_be_bytes());
    fix_checksum(&mut absent)?;

    let mut link = Link::new(
        vec![event(duplicate)?, event(oversized)?, event(absent)?],
        Some(0),
    )?;
    let report = probe(None, 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert_eq!(report.unmatched_packets(), 3);
    Ok(())
}

#[test]
fn valid_unknown_option_and_repeated_reply_preserve_one_claim() -> Result<(), Box<dyn Error>> {
    let mut extra = RESPONSE.to_vec();
    extra.extend_from_slice(&[99, 1, 0, 0, 0, 0, 0, 0]);
    extra
        .get_mut(18..20)
        .ok_or("missing IPv6 length")?
        .copy_from_slice(&40_u16.to_be_bytes());
    fix_checksum(&mut extra)?;
    let mut link = Link::new(vec![event(extra)?, event(RESPONSE.to_vec())?], Some(0))?;
    let report = probe(Some(REMOTE_MAC), 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Observed);
    assert_eq!(report.observations().len(), 1);
    assert!(!report.has_conflicting_identities());
    assert_eq!(report.unmatched_packets(), 0);
    Ok(())
}

#[test]
fn wrong_ipv6_source_or_destination_is_not_accepted() -> Result<(), Box<dyn Error>> {
    let mut unspecified = RESPONSE.to_vec();
    unspecified.get_mut(22..38).ok_or("missing source")?.fill(0);
    fix_checksum(&mut unspecified)?;
    let mut destination = RESPONSE.to_vec();
    *destination.get_mut(53).ok_or("missing destination")? = 3;
    fix_checksum(&mut destination)?;
    let mut link = Link::new(vec![event(unspecified)?, event(destination)?], Some(0))?;
    let report = probe(None, 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert_eq!(report.unmatched_packets(), 2);
    Ok(())
}

#[test]
fn proxy_advertisement_retains_its_actual_ipv6_source() -> Result<(), Box<dyn Error>> {
    let mut proxy = RESPONSE.to_vec();
    *proxy.get_mut(37).ok_or("missing source address")? = 3;
    fix_checksum(&mut proxy)?;
    let mut link = Link::new(vec![event(proxy)?], Some(0))?;
    let report = probe(None, 10, 4096)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Observed);
    let observation = report.observations().first().ok_or("missing observation")?;
    assert_eq!(
        observation.source_ip(),
        "fe80::3".parse::<std::net::Ipv6Addr>()?
    );
    Ok(())
}

#[test]
fn distinct_claims_stop_at_the_bounded_observation_capacity() -> Result<(), Box<dyn Error>> {
    let mut events = Vec::new();
    for host in 2_u8..=65 {
        events.push(event(with_mac([2, 0, 0, 0, 0, host])?)?);
    }
    let mut link = Link::new(events, Some(0))?;
    let report = probe(None, 128, 8192)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.summary().stop_reason(), StopReason::ObservationLimit);
    assert_eq!(report.summary().received_packets(), 64);
    assert_eq!(report.observations().len(), 64);
    assert!(report.has_conflicting_identities());
    Ok(())
}

struct NdpHarness;

impl ProbeHarness for NdpHarness {
    type Report = NdpReport;
    fn run(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(NdpProbe::new(
            MacAddress::new(LOCAL_MAC)?,
            "fe80::1".parse()?,
            64,
            "fe80::2".parse()?,
            None,
            limits,
        )?
        .run(link, cancelled)?)
    }
    fn run_until(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(NdpProbe::new(
            MacAddress::new(LOCAL_MAC)?,
            "fe80::1".parse()?,
            64,
            "fe80::2".parse()?,
            None,
            limits,
        )?
        .run_until(link, cancelled, deadline)?)
    }
    fn summary(report: &Self::Report) -> &RunSummary {
        report.summary()
    }
    fn observations(report: &Self::Report) -> usize {
        report.observations().len()
    }
    fn is_observed(report: &Self::Report) -> bool {
        report.status() == NeighborStatus::Observed
    }
    fn is_inconclusive(report: &Self::Report) -> bool {
        report.status() == NeighborStatus::Inconclusive
    }
    fn valid_frame(&self) -> Vec<u8> {
        RESPONSE.to_vec()
    }
    fn unrelated_frame(&self) -> Vec<u8> {
        vec![0; 60]
    }
}

#[test]
fn shared_probe_invariants_hold() -> Result<(), Box<dyn Error>> {
    crate::probe_invariants::verify(&NdpHarness)
}
