use std::net::{IpAddr, Ipv4Addr};

use l2_codecs::evpn::{
    EthernetTagVniMapping, EvpnFinding, EvpnRouteObservation, MacMobility,
    analyze_route_observations, decode_mac_ip_advertisement, decode_mac_mobility,
};

fn route(mac: [u8; 6], ip: [u8; 4], tag: u32, label: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
    body.extend_from_slice(&[0; 10]);
    body.extend_from_slice(&tag.to_be_bytes());
    body.push(48);
    body.extend_from_slice(&mac);
    body.push(32);
    body.extend_from_slice(&ip);
    let [_, label_high, label_middle, label_low] = label.to_be_bytes();
    body.extend_from_slice(&[label_high, label_middle, label_low]);
    let mut nlri = vec![2, u8::try_from(body.len()).unwrap_or(u8::MAX)];
    nlri.extend_from_slice(&body);
    nlri
}

fn observation(
    mac: [u8; 6],
    ip: [u8; 4],
    tag: u32,
    vni: u32,
    vtep: [u8; 4],
    sequence: u32,
    sticky: bool,
) -> Result<EvpnRouteObservation, Box<dyn std::error::Error>> {
    Ok(EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route(mac, ip, tag, vni))?,
        IpAddr::V4(Ipv4Addr::from(vtep)),
        IpAddr::V4(Ipv4Addr::from(vtep)),
        vni,
        Some(MacMobility::new(sequence, sticky)),
    )?)
}

#[test]
fn decodes_type_two_and_mobility() -> Result<(), Box<dyn std::error::Error>> {
    let decoded =
        decode_mac_ip_advertisement(&route([0x02, 0, 0, 0, 0, 1], [192, 0, 2, 10], 37, 5000))?;
    assert_eq!(decoded.route_distinguisher(), [0, 1, 0, 0, 0, 0, 0, 1]);
    assert_eq!(decoded.ethernet_tag(), 37);
    assert_eq!(decoded.mac(), [0x02, 0, 0, 0, 0, 1]);
    assert_eq!(decoded.ip(), Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    assert_eq!(decoded.label_or_vni(), 5000);

    let mobility = decode_mac_mobility(&[0x06, 0x00, 0x01, 0, 0, 0, 0, 9])?;
    assert!(mobility.sticky());
    assert_eq!(mobility.sequence(), 9);
    Ok(())
}

#[test]
fn rejects_malformed_type_two() -> Result<(), Box<dyn std::error::Error>> {
    let mut wrong_mac = route([2, 0, 0, 0, 0, 1], [192, 0, 2, 1], 1, 100);
    *wrong_mac.get_mut(24).ok_or("missing MAC length")? = 47;
    assert!(decode_mac_ip_advertisement(&wrong_mac).is_err());

    let complete = route([2, 0, 0, 0, 0, 1], [192, 0, 2, 1], 1, 100);
    let truncated = complete.get(..30).ok_or("missing truncated fixture")?;
    assert!(decode_mac_ip_advertisement(truncated).is_err());
    assert!(decode_mac_mobility(&[0x06, 0, 0, 1, 0, 0, 0, 1]).is_err());
    Ok(())
}

#[test]
fn finds_mapping_regression_sticky_duplicate_and_conflict() -> Result<(), Box<dyn std::error::Error>>
{
    let mac = [0x02, 0, 0, 0, 0, 7];
    let ip = [192, 0, 2, 7];
    let routes = vec![
        observation(mac, ip, 37, 5000, [10, 0, 0, 1], 10, true)?,
        observation(mac, ip, 37, 5001, [10, 0, 0, 2], 9, false)?,
        observation(mac, ip, 37, 5001, [10, 0, 0, 3], 9, false)?,
    ];
    let report = analyze_route_observations(&routes, &[EthernetTagVniMapping::new(37, 5000)?])?;
    assert!(
        report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::EthernetTagVniMismatch { .. }))
    );
    assert!(
        report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::MobilitySequenceRegression { .. }))
    );
    assert!(
        report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::StickyMacViolation { .. }))
    );
    assert!(
        report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::DuplicateMacIp { .. }))
    );
    assert!(
        report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::ConflictingPath { .. }))
    );
    Ok(())
}

#[test]
fn finds_mac_mobility_oscillation() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [0x02, 0, 0, 0, 0, 9];
    let ip = [192, 0, 2, 9];
    let routes = vec![
        observation(mac, ip, 9, 9000, [10, 0, 0, 1], 1, false)?,
        observation(mac, ip, 9, 9000, [10, 0, 0, 2], 2, false)?,
        observation(mac, ip, 9, 9000, [10, 0, 0, 1], 3, false)?,
    ];
    let report = analyze_route_observations(&routes, &[EthernetTagVniMapping::new(9, 9000)?])?;
    assert!(
        report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::MacMobilityOscillation { .. }))
    );
    Ok(())
}

#[test]
fn isolates_independent_broadcast_domains() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [0x02, 0, 0, 0, 0, 0x11];
    let ip = [192, 0, 2, 11];
    let routes = vec![
        observation(mac, ip, 1, 100, [10, 0, 0, 1], 10, true)?,
        observation(mac, ip, 2, 200, [10, 0, 0, 2], 1, false)?,
        observation(mac, ip, 0, 300, [10, 0, 0, 3], 5, false)?,
        observation(mac, ip, 0, 400, [10, 0, 0, 4], 2, false)?,
    ];
    let report = analyze_route_observations(&routes, &[])?;
    assert_eq!(report.findings(), &[]);
    Ok(())
}

#[test]
fn normal_mobility_move_does_not_report_duplicate_mac_ip() -> Result<(), Box<dyn std::error::Error>>
{
    let mac = [0x02, 0, 0, 0, 0, 0x12];
    let ip = [192, 0, 2, 12];
    let normal_move = vec![
        observation(mac, ip, 12, 1200, [10, 0, 0, 1], 1, false)?,
        observation(mac, ip, 12, 1200, [10, 0, 0, 2], 2, false)?,
    ];
    let report = analyze_route_observations(&normal_move, &[])?;
    assert_eq!(report.findings(), &[]);

    let concurrent = vec![
        observation(mac, ip, 12, 1200, [10, 0, 0, 1], 2, false)?,
        observation(mac, ip, 12, 1200, [10, 0, 0, 2], 2, false)?,
    ];
    let duplicate_report = analyze_route_observations(&concurrent, &[])?;
    assert!(
        duplicate_report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::DuplicateMacIp { .. }))
    );
    Ok(())
}

#[test]
fn repeated_observations_preserve_mobility_oscillation() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [0x02, 0, 0, 0, 0, 0x13];
    let ip = [192, 0, 2, 13];
    let routes = vec![
        observation(mac, ip, 13, 1300, [10, 0, 0, 1], 1, false)?,
        observation(mac, ip, 13, 1300, [10, 0, 0, 2], 2, false)?,
        observation(mac, ip, 13, 1300, [10, 0, 0, 2], 2, false)?,
        observation(mac, ip, 13, 1300, [10, 0, 0, 1], 3, false)?,
    ];
    let report = analyze_route_observations(&routes, &[])?;
    assert!(
        report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::MacMobilityOscillation { .. }))
    );
    assert!(
        !report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::DuplicateMacIp { .. }))
    );
    Ok(())
}

fn route_with_esi(mac: [u8; 6], ip: [u8; 4], esi: [u8; 10], tag: u32, label: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
    body.extend_from_slice(&esi);
    body.extend_from_slice(&tag.to_be_bytes());
    body.push(48);
    body.extend_from_slice(&mac);
    body.push(32);
    body.extend_from_slice(&ip);
    let [_, label_high, label_middle, label_low] = label.to_be_bytes();
    body.extend_from_slice(&[label_high, label_middle, label_low]);
    let mut nlri = vec![2, u8::try_from(body.len()).unwrap_or(u8::MAX)];
    nlri.extend_from_slice(&body);
    nlri
}

#[test]
fn shared_nonzero_esi_multihoming_does_not_report_false_conflicts()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [0x02, 0, 0, 0, 0, 0x14];
    let ip = [192, 0, 2, 14];
    let esi = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let pe1 = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route_with_esi(mac, ip, esi, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1400,
        None,
    )?;
    let pe2 = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route_with_esi(mac, ip, esi, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        1400,
        None,
    )?;
    let report = analyze_route_observations(&[pe1, pe2], &[])?;
    assert_eq!(report.findings(), &[]);

    // Conflicting next-hop on a second VTEP within the shared ESI must still report ConflictingPath
    let pe2_conflict = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route_with_esi(mac, ip, esi, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        1400,
        None,
    )?;
    let conflict_report = analyze_route_observations(&[pe1, pe2, pe2_conflict], &[])?;
    assert!(
        conflict_report
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::ConflictingPath { .. }))
    );

    // Transitioning single-homed (zero ESI) -> multihomed (ESI-X) on VTEP A must recognize VTEP B on ESI-X
    let single_homed_a = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route(mac, ip, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1400,
        None,
    )?;
    let multihomed_a = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route_with_esi(mac, ip, esi, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1400,
        Some(MacMobility::new(1, false)),
    )?;
    let multihomed_b = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route_with_esi(mac, ip, esi, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        1400,
        Some(MacMobility::new(1, false)),
    )?;
    let transition_report =
        analyze_route_observations(&[single_homed_a, multihomed_a, multihomed_b], &[])?;
    assert_eq!(transition_report.findings(), &[]);
    Ok(())
}

#[test]
fn sticky_same_vtep_esi_transition_recognizes_multihomed_peer()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [0x02, 0, 0, 0, 0, 0x16];
    let ip = [192, 0, 2, 16];
    let esi = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    // Transitioning sticky single-homed -> multihomed on VTEP A must refresh the sticky owner's ESI for VTEP B
    let sticky_single_a = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route(mac, ip, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1400,
        Some(MacMobility::new(0, true)),
    )?;
    let sticky_multi_a = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route_with_esi(mac, ip, esi, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1400,
        Some(MacMobility::new(1, true)),
    )?;
    let sticky_multi_b = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route_with_esi(mac, ip, esi, 14, 1400))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        1400,
        Some(MacMobility::new(1, true)),
    )?;
    let sticky_transition =
        analyze_route_observations(&[sticky_single_a, sticky_multi_a, sticky_multi_b], &[])?;
    assert_eq!(sticky_transition.findings(), &[]);
    Ok(())
}

#[test]
fn absent_mobility_community_normalizes_to_sequence_zero() -> Result<(), Box<dyn std::error::Error>>
{
    let mac = [0x02, 0, 0, 0, 0, 0x15];
    let ip = [192, 0, 2, 15];
    let unsequenced = |vtep: [u8; 4]| -> Result<EvpnRouteObservation, Box<dyn std::error::Error>> {
        Ok(EvpnRouteObservation::new(
            decode_mac_ip_advertisement(&route(mac, ip, 15, 1500))?,
            IpAddr::V4(Ipv4Addr::from(vtep)),
            IpAddr::V4(Ipv4Addr::from(vtep)),
            1500,
            None,
        )?)
    };

    // Initial absent community (sequence 0) -> B/1 -> A/2 must emit MacMobilityOscillation
    let oscillation = analyze_route_observations(
        &[
            unsequenced([10, 0, 0, 1])?,
            observation(mac, ip, 15, 1500, [10, 0, 0, 2], 1, false)?,
            observation(mac, ip, 15, 1500, [10, 0, 0, 1], 2, false)?,
        ],
        &[],
    )?;
    assert!(
        oscillation
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::MacMobilityOscillation { .. }))
    );

    // Later absent community (sequence 0) after sequence 1 must emit MobilitySequenceRegression
    let regression = analyze_route_observations(
        &[
            observation(mac, ip, 15, 1500, [10, 0, 0, 1], 1, false)?,
            unsequenced([10, 0, 0, 1])?,
        ],
        &[],
    )?;
    assert!(regression.findings().iter().any(|item| matches!(
        item,
        EvpnFinding::MobilitySequenceRegression {
            previous: 1,
            observed: 0,
            ..
        }
    )));

    // Absent community and explicit sequence 0 on the same VTEP with different next-hops must emit ConflictingPath
    let explicit_zero_other_nh = EvpnRouteObservation::new(
        decode_mac_ip_advertisement(&route(mac, ip, 15, 1500))?,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1500,
        Some(MacMobility::new(0, false)),
    )?;
    let conflict =
        analyze_route_observations(&[unsequenced([10, 0, 0, 1])?, explicit_zero_other_nh], &[])?;
    assert!(
        conflict
            .findings()
            .iter()
            .any(|item| matches!(item, EvpnFinding::ConflictingPath { .. }))
    );
    Ok(())
}

#[test]
fn sticky_mac_violation_is_emitted_once_per_conflicting_sticky_observation()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [0x02, 0, 0, 0, 0, 0x17];
    let ip = [192, 0, 2, 17];
    let vtep_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let vtep_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let vtep_c = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));

    // Pinned on VTEP A, then a sticky advertisement arrives from VTEP B: must emit exactly once
    let routes = vec![
        observation(mac, ip, 17, 1700, [10, 0, 0, 1], 1, true)?,
        observation(mac, ip, 17, 1700, [10, 0, 0, 2], 2, true)?,
    ];
    let report = analyze_route_observations(&routes, &[])?;
    let violations: Vec<_> = report
        .findings()
        .iter()
        .filter(|item| matches!(item, EvpnFinding::StickyMacViolation { .. }))
        .copied()
        .collect();
    assert_eq!(
        violations,
        vec![EvpnFinding::StickyMacViolation {
            mac,
            pinned: vtep_a,
            observed: vtep_b,
        }]
    );

    // A third sticky advertisement from VTEP C still reports one violation against pinned VTEP A
    let three = vec![
        observation(mac, ip, 17, 1700, [10, 0, 0, 1], 1, true)?,
        observation(mac, ip, 17, 1700, [10, 0, 0, 2], 2, true)?,
        observation(mac, ip, 17, 1700, [10, 0, 0, 3], 3, true)?,
    ];
    let report = analyze_route_observations(&three, &[])?;
    let violations: Vec<_> = report
        .findings()
        .iter()
        .filter(|item| matches!(item, EvpnFinding::StickyMacViolation { .. }))
        .copied()
        .collect();
    assert_eq!(
        violations,
        vec![
            EvpnFinding::StickyMacViolation {
                mac,
                pinned: vtep_a,
                observed: vtep_b,
            },
            EvpnFinding::StickyMacViolation {
                mac,
                pinned: vtep_a,
                observed: vtep_c,
            },
        ]
    );
    Ok(())
}
