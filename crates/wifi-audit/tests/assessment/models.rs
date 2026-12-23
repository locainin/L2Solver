use wifi_audit::{
    AuditError, PmfRequirement, Verdict, WirelessNetworkPolicy, WirelessPolicy, assess,
};
use wifi_core::MacAddress;
use wifi_discovery::SecurityMode;

use super::support::{
    EXPECTED_AP, TestResult, beacon, beacon_with, observe_frames, policy_with, rsn, verdict, wpa,
};

#[test]
fn errors_and_security_modes_reported() -> TestResult {
    let errors = [
        (
            AuditError::InvalidPolicy("bad"),
            "invalid wireless policy: bad",
        ),
        (
            AuditError::PolicyLimit {
                field: "networks",
                count: 257,
                maximum: 256,
            },
            "wireless policy networks count 257 exceeds limit 256",
        ),
        (
            AuditError::AssessmentLimit {
                field: "radio coverage",
                count: 257,
                maximum: 256,
            },
            "wireless assessment radio coverage count 257 exceeds limit 256",
        ),
    ];
    for (err, expected) in errors {
        assert_eq!(err.to_string(), expected);
    }

    let mixed_ie = [wpa(), rsn(&[8], 0)].concat();
    let frames = [
        beacon_with([2, 0, 0, 0, 0, 2], b"Wep", 0x0010, &[]),
        beacon_with([2, 0, 0, 0, 0, 3], b"Legacy", 0x0010, &wpa()),
        beacon_with([2, 0, 0, 0, 0, 4], b"Mixed", 0x0010, &mixed_ie),
        beacon_with(
            [2, 0, 0, 0, 0, 5],
            b"Transition",
            0x0010,
            &rsn(&[2, 8], 0x00c0),
        ),
    ];
    let refs: Vec<_> = frames
        .iter()
        .enumerate()
        .map(|(i, f)| (20 + u64::try_from(i).unwrap_or(0), 1_000, f.as_slice()))
        .collect();
    let assessment = assess(&observe_frames(&refs)?, &WirelessPolicy::default(), &[])?;
    for id in [
        "WIFI-ENC-WEP",
        "WIFI-ENC-WPA",
        "WIFI-ENC-MIXED",
        "WIFI-ENC-TRANSITION",
    ] {
        assert!(assessment.exposure(id).is_some(), "missing {id}");
    }
    assert!(assessment.exposure("WIFI-PMF-001").is_none());
    Ok(())
}

#[test]
fn pmf_channel_and_wps_policies_checked() -> TestResult {
    let cap_policy = policy_with(true, PmfRequirement::Capable)?;
    let no_pmf = beacon_with(EXPECTED_AP, b"Corp", 0x0010, &rsn(&[8], 0));
    let res = assess(&observe_frames(&[(30, 1_000, &no_pmf)])?, &cap_policy, &[])?;
    let finding = res.finding("WIFI-PMF-POLICY-001").ok_or("missing PMF")?;
    assert_eq!(
        (finding.verdict(), finding.observed()),
        (Verdict::Fail, "PMF not advertised")
    );
    assert!(res.exposure("WIFI-PMF-001").is_some());

    let ok_pmf = beacon(EXPECTED_AP, true, false);
    let res = assess(&observe_frames(&[(31, 1_000, &ok_pmf)])?, &cap_policy, &[])?;
    assert!(res.finding("WIFI-PMF-POLICY-001").is_none());

    let req_policy = policy_with(true, PmfRequirement::Required)?;
    let mixed = beacon_with(
        EXPECTED_AP,
        b"Corp",
        0x0010,
        &[wpa(), rsn(&[8], 0x00c0)].concat(),
    );
    let res = assess(&observe_frames(&[(1, 10, &mixed)])?, &req_policy, &[])?;
    assert_eq!(
        verdict(&res, "WIFI-PMF-POLICY-001"),
        Some(Verdict::Potential)
    );
    assert!(
        res.finding("WIFI-PMF-POLICY-001")
            .ok_or("missing")?
            .observed()
            .contains("legacy WPA")
    );
    assert_eq!(verdict(&res, "WIFI-SEC-POLICY-001"), Some(Verdict::Fail));
    assert!(res.exposure("WIFI-ENC-MIXED").is_some());

    let weak = beacon_with(
        EXPECTED_AP,
        b"Corp",
        0x0010,
        &[rsn(&[8], 0x0080), rsn(&[8], 0x00c0)].concat(),
    );
    let res = assess(&observe_frames(&[(1, 10, &weak)])?, &req_policy, &[])?;
    assert_eq!(verdict(&res, "WIFI-PMF-POLICY-001"), Some(Verdict::Fail));
    Ok(())
}

#[test]
fn incompatible_pmf_channel_and_wps_policies() -> TestResult {
    let ok_pmf = beacon(EXPECTED_AP, true, false);
    for (seq, (bssid, ssid, elements, mode)) in [
        (
            [2, 0, 0, 0, 0, 2],
            b"Wep".as_slice(),
            Vec::new(),
            SecurityMode::Wep,
        ),
        (
            [2, 0, 0, 0, 0, 3],
            b"Legacy".as_slice(),
            wpa(),
            SecurityMode::WpaLegacy,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let net = WirelessNetworkPolicy::new(ssid.to_vec())?
            .with_allowed_bssids(vec![MacAddress::new(bssid)])?
            .with_security_modes(vec![mode])?
            .with_pmf(PmfRequirement::Required);
        let frame = beacon_with(bssid, ssid, 0x0010, &elements);
        let survey = observe_frames(&[(u64::try_from(seq)?, 1_000, &frame)])?;
        let res = assess(&survey, &WirelessPolicy::new(vec![net])?, &[])?;
        let finding = res.finding("WIFI-PMF-POLICY-001").ok_or("missing")?;
        assert_eq!(finding.verdict(), Verdict::Potential);
        assert!(finding.observed().contains("not applicable"));
        assert!(res.exposure("WIFI-PMF-001").is_none());
    }

    let ch_net = WirelessNetworkPolicy::new(b"Corp".to_vec())?
        .with_allowed_bssids(vec![MacAddress::new(EXPECTED_AP)])?
        .with_security_modes(vec![SecurityMode::Wpa3Personal])?
        .with_pmf(PmfRequirement::Required)
        .with_allowed_channels(vec![1])?;
    let ch_res = assess(
        &observe_frames(&[(32, 1_000, &ok_pmf)])?,
        &WirelessPolicy::new(vec![ch_net])?,
        &[],
    )?;
    assert!(ch_res.finding("WIFI-CHANNEL-POLICY-001").is_some());

    let wps_net = WirelessNetworkPolicy::new(b"Corp".to_vec())?.with_wps_allowed(true);
    let wps_frame = beacon(EXPECTED_AP, false, true);
    let wps_res = assess(
        &observe_frames(&[(33, 1_000, &wps_frame)])?,
        &WirelessPolicy::new(vec![wps_net])?,
        &[],
    )?;
    assert!(wps_res.finding("WIFI-WPS-POLICY-001").is_none());
    Ok(())
}

#[test]
fn policy_limits_are_bounded() -> TestResult {
    let base = WirelessNetworkPolicy::new(b"Corp".to_vec())?;
    let bssids: Vec<_> = (0..=256_u16)
        .map(|i| {
            let [hi, lo] = i.to_be_bytes();
            MacAddress::new([2, 0, 0, 0, hi, lo])
        })
        .collect();
    assert!(
        base.clone()
            .with_allowed_bssids(bssids.get(..256).ok_or("prefix")?.to_vec())
            .is_ok()
    );
    assert!(matches!(
        base.clone().with_allowed_bssids(bssids),
        Err(AuditError::PolicyLimit {
            field: "BSSIDs",
            count: 257,
            maximum: 256
        })
    ));

    assert!(
        base.clone()
            .with_security_modes(vec![SecurityMode::Wpa3Personal; 16])
            .is_ok()
    );
    assert!(matches!(
        base.clone()
            .with_security_modes(vec![SecurityMode::Wpa3Personal; 17]),
        Err(AuditError::PolicyLimit {
            field: "security modes",
            count: 17,
            maximum: 16
        })
    ));

    let mut channels: Vec<u16> = (1..=256).collect();
    assert!(base.clone().with_allowed_channels(channels.clone()).is_ok());
    channels.push(257);
    assert!(matches!(
        base.with_allowed_channels(channels),
        Err(AuditError::PolicyLimit {
            field: "channels",
            count: 257,
            maximum: 256
        })
    ));

    let networks: Vec<_> = (0..=256_u16)
        .map(|i| WirelessNetworkPolicy::new(i.to_be_bytes().to_vec()))
        .collect::<Result<_, _>>()?;
    assert!(WirelessPolicy::new(networks.get(..256).ok_or("prefix")?.to_vec()).is_ok());
    assert!(matches!(
        WirelessPolicy::new(networks),
        Err(AuditError::PolicyLimit {
            field: "networks",
            count: 257,
            maximum: 256
        })
    ));
    Ok(())
}

#[test]
fn ssid_length_counts_raw_octets() -> TestResult {
    for length in [0, 33] {
        assert!(matches!(
            WirelessNetworkPolicy::new(vec![0xff; length]),
            Err(AuditError::InvalidPolicy(_))
        ));
    }
    let network = WirelessNetworkPolicy::new(vec![0xff; 32])?;
    assert!(matches!(
        network.clone().with_allowed_channels(vec![0, 1]),
        Err(AuditError::InvalidPolicy(_))
    ));
    let network = network.with_allowed_channels(vec![6, 1, 6])?;
    WirelessPolicy::new(vec![network.clone()])?;
    assert!(matches!(
        WirelessPolicy::new(vec![network.clone(), network]),
        Err(AuditError::InvalidPolicy(_))
    ));
    Ok(())
}
