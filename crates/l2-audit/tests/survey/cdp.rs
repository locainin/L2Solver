use super::common::{captured, ethernet_frame};
use l2_audit::{
    Disposition, FingerprintStatus, Policy, PortBinding, Protocol, SegmentExpectations, Survey,
};
use std::collections::BTreeMap;
use std::error::Error;

const SNAP: &[u8] = &[0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0];
// This packet has an independently checked odd-length checksum
const CDP: &[u8] = &[
    2, 0x78, 0xe6, 0xbe, 0, 1, 0, 0x0c, b's', b'w', b'i', b't', b'c', b'h', b'-', b'a', 0, 3, 0,
    0x0b, b'G', b'i', b'1', b'/', b'0', b'/', b'1',
];
const MISSING_PORT: &[u8] = &[
    2, 0x78, 0x8f, 0xc5, 0, 1, 0, 0x0c, b's', b'w', b'i', b't', b'c', b'h', b'-', b'a',
];

fn policy() -> Policy {
    Policy {
        schema_version: Some(2),
        segments: Some(BTreeMap::from([(
            "access".into(),
            SegmentExpectations {
                protocols: BTreeMap::from([(Protocol::Cdp, Disposition::Forbidden)]),
                ..SegmentExpectations::default()
            },
        )])),
        ports: Some(vec![PortBinding {
            section: 0,
            index: 0,
            segment: "access".into(),
            role: "access".into(),
        }]),
        ..Policy::default()
    }
}

fn frame(body: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let payload = [SNAP, body].concat();
    Ok(ethernet_frame(
        [1, 0, 0x0c, 0xcc, 0xcc, 0xcc],
        [2, 0, 0, 0, 0, 1],
        u16::try_from(payload.len())?,
        &payload,
    ))
}

#[test]
fn rejected_cdp_no_claims() -> Result<(), Box<dyn Error>> {
    let mut corrupt = CDP.to_vec();
    *corrupt.last_mut().ok_or("missing CDP byte")? ^= 1;
    for (body, status) in [
        (&[][..], FingerprintStatus::Truncated),
        (corrupt.as_slice(), FingerprintStatus::Malformed),
        (&[3, 0, 0, 0][..], FingerprintStatus::Unsupported),
        (MISSING_PORT, FingerprintStatus::Unsupported),
    ] {
        let mut survey = Survey::new();
        survey.observe(&captured(frame(body)?)?)?;
        let report = survey.finish(&policy())?;
        let interface = report.interfaces.first().ok_or("missing interface")?;
        assert_eq!(interface.identities, []);
        assert!(
            interface
                .protocols
                .iter()
                .any(|item| { item.protocol == Protocol::Cdp && item.status == status })
        );
        match status {
            FingerprintStatus::Truncated => assert_eq!(report.quality.malformed, 1),
            FingerprintStatus::Malformed => assert_eq!(report.quality.invalid, 1),
            FingerprintStatus::Unsupported => {
                assert_eq!(report.quality.unsupported_fingerprints, 1);
            }
            FingerprintStatus::Observed => return Err("unexpected status".into()),
        }
        assert!(
            report
                .findings
                .iter()
                .all(|item| item.check_id != "CTRL-POLICY-001")
        );
        assert!(
            report
                .exposures
                .iter()
                .all(|item| item.check_id != "CDP-OBS-001")
        );
        assert!(
            report
                .plan
                .entries
                .iter()
                .any(|item| { item.check_id == "CDP-OBS-001" && !item.applicable })
        );
    }
    Ok(())
}

#[test]
fn valid_cdp_claims() -> Result<(), Box<dyn Error>> {
    let mut survey = Survey::new();
    survey.observe(&captured(frame(CDP)?)?)?;
    let report = survey.finish(&policy())?;
    let interface = report.interfaces.first().ok_or("missing interface")?;
    assert!(
        interface
            .identities
            .iter()
            .any(|item| item.protocol == Protocol::Cdp)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|item| item.check_id == "CTRL-POLICY-001")
    );
    assert!(
        report
            .exposures
            .iter()
            .any(|item| item.check_id == "CDP-OBS-001")
    );
    assert!(
        report
            .plan
            .entries
            .iter()
            .any(|item| { item.check_id == "CDP-OBS-001" && item.applicable })
    );
    Ok(())
}
