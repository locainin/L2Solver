//! Regression tests for verified audit, forensics, exposure, and planner fixes

use l2_audit::{
    AssessmentProfile, AuditError, BridgeIdentity, CoverageStatus, Disposition,
    InterfaceObservation, MAX_EXPOSURES, MisconfigurationKind, MisconfigurationObservation,
    Neighbor, NetworkAddress, PlannerInput, Policy, PortBinding, PortRole, Protocol,
    ProtocolIdentityObservation, Quality, Recommendation, Requirement, ResourceLimit,
    SegmentExpectations, Severity, SourceLabelMapError, StpObservation, Survey, SurveyLimits,
    Verdict, VlanObservation, assess, assess_with_input, catalog, infer_port_role, plan_passive,
};
use l2_capture::{CaptureMetadata, CapturedFrame, Direction, FcsStatus, InterfaceId, VlanAuxData};
use l2_discovery::IdentityRole;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
};

type TestResult = Result<(), Box<dyn Error>>;

const DNS_QUERY: [u8; 22] = [
    0x00, 0x2a, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 4, b'h', b'o', b's',
    b't', 0, 0, 1, 0, 1,
];

const DNS_RESPONSE: [u8; 38] = [
    0x00, 0x2a, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 4, b'h', b'o', b's',
    b't', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 9,
];

fn blank_interface(index: u32) -> InterfaceObservation {
    InterfaceObservation {
        frames: 1,
        macs: vec!["00:11:22:33:44:55".into()],
        untagged_packet: Some(1),
        ..crate::blank_interface(0, index)
    }
}

fn captured_fcs(
    bytes: Vec<u8>,
    vlan_aux: Option<VlanAuxData>,
    fcs: FcsStatus,
) -> Result<CapturedFrame, Box<dyn Error>> {
    let original_len = u32::try_from(bytes.len())?;
    let metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 0,
        },
        original_len,
        None,
        None,
        Direction::Unknown,
        vlan_aux,
        fcs,
    );
    Ok(CapturedFrame::new(bytes, metadata)?)
}

fn ipv4_udp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ports: (u16, u16),
    payload: &[u8],
    vlan_tci: Option<u16>,
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    if let Some(tci) = vlan_tci {
        frame.extend_from_slice(&0x8100_u16.to_be_bytes());
        frame.extend_from_slice(&tci.to_be_bytes());
    }
    frame.extend_from_slice(&0x0800_u16.to_be_bytes());
    let udp_len = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    let ip_len = 20 + udp_len;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&ports.0.to_be_bytes());
    frame.extend_from_slice(&ports.1.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(payload);
    frame
}

fn arp_frame(sender_mac: [u8; 6], sender_ip: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&sender_mac);
    frame.extend_from_slice(&0x0806_u16.to_be_bytes());
    frame.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    frame.extend_from_slice(&sender_mac);
    frame.extend_from_slice(&sender_ip);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&sender_ip);
    frame
}

fn root_interface(index: u32) -> InterfaceObservation {
    let mut observed = blank_interface(index);
    observed.stp_frames = 1;
    observed.stp_packet = Some(1);
    observed.stp.push(StpObservation {
        root: BridgeIdentity {
            priority: 32_768,
            system_id_extension: 0,
            mac: "00:11:22:33:44:55".into(),
        },
        version: "Rstp".into(),
        packet: 1,
        frames: 1,
    });
    observed
}

#[test]
fn schema_v3_policy_fails_closed_without_source_labels() -> TestResult {
    let policy: Policy = serde_json::from_str(
        r#"{
            "schema_version": 3,
            "segments": {"guest": {"allowed_vlans": [10]}},
            "ports": [{"source": "desk-01", "segment": "guest", "role": "access"}]
        }"#,
    )?;
    policy.validate()?;

    let mut observed = blank_interface(0);
    observed.vlans.push(VlanObservation {
        tags: vec![(0x8100, 99)],
        packet: 1,
    });

    assert_eq!(
        assess(
            std::slice::from_ref(&observed),
            &policy,
            &Quality::default()
        )
        .err(),
        Some(AuditError::SourceMapping(
            SourceLabelMapError::MissingMapping
        ))
    );
    assert_eq!(
        assess_with_input(
            &[observed],
            &policy,
            &Quality::default(),
            &PlannerInput::new()
        )
        .err(),
        Some(AuditError::SourceMapping(
            SourceLabelMapError::MissingMapping
        ))
    );
    Ok(())
}

#[test]
fn reserved_vid_4095_fails_closed_in_vlan_policy() -> TestResult {
    let mut observed = blank_interface(0);
    observed.untagged_packet = None;
    observed.vlans.push(VlanObservation {
        tags: vec![(0x8100, 0x0fff)],
        packet: 4,
    });
    let strict_policy = Policy {
        allowed_vlans: Some(Vec::new()),
        allow_untagged: Some(false),
        allow_priority_tagged: Some(false),
        ..Policy::default()
    };
    let result = assess(&[observed], &strict_policy, &Quality::default())?;
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.check_id == "VLAN-001" && f.verdict == Verdict::Fail),
        "reserved VID 4095 must fail allowed_vlans policy"
    );
    Ok(())
}

#[test]
fn reserved_vid_4095_excluded_from_dns_correlation() -> TestResult {
    for (inband, aux) in [
        (Some(0x0fff), None),
        (
            None,
            Some(VlanAuxData {
                tpid: 0x8100,
                tci: 0x0fff,
            }),
        ),
    ] {
        let mut survey = Survey::new();
        for raw in [
            ipv4_udp(
                [2, 0, 0, 0, 0, 1],
                [2, 0, 0, 0, 0, 2],
                [192, 0, 2, 10],
                [192, 0, 2, 53],
                (53000, 53),
                &DNS_QUERY,
                inband,
            ),
            ipv4_udp(
                [2, 0, 0, 0, 0, 2],
                [2, 0, 0, 0, 0, 1],
                [192, 0, 2, 53],
                [192, 0, 2, 10],
                (53, 53000),
                &DNS_RESPONSE,
                inband,
            ),
            ipv4_udp(
                [2, 0, 0, 0, 0, 1],
                [2, 0, 0, 0, 0, 2],
                [192, 0, 2, 10],
                [198, 51, 100, 9],
                (40000, 80),
                b"hi",
                inband,
            ),
        ] {
            survey.observe(&captured_fcs(raw, aux, FcsStatus::Absent)?)?;
        }
        let report = survey.finish(&Policy::default())?;
        assert_eq!(report.forensics.dns_observations.len(), 2);
        assert!(report.forensics.dns_matches.is_empty());
        assert!(report.forensics.dns_address_uses.is_empty());
    }
    Ok(())
}

#[test]
fn exposure_truncation_prioritizes_anomalies_and_marks_limit() -> TestResult {
    let mut observed = blank_interface(0);
    // Saturate with MAX_EXPOSURES Info-level LLDP neighbors alongside higher-severity anomalies
    for i in 0..MAX_EXPOSURES {
        let hi = u8::try_from((i >> 8) & 0xff)?;
        let lo = u8::try_from(i & 0xff)?;
        observed.neighbors.push(Neighbor {
            chassis_id: vec![hi, lo],
            port_id: vec![1],
            system_name: b"sw".to_vec(),
            packet: u64::try_from(i + 10)?,
        });
    }
    observed.identities.extend([
        ProtocolIdentityObservation {
            protocol: Protocol::Arp,
            role: IdentityRole::AddressClaim,
            source_mac: "02:00:00:00:00:01".into(),
            claimed_mac: Some("02:00:00:00:00:01".into()),
            address: Some(NetworkAddress::Ipv4([192, 0, 2, 1])),
            vlan_tags: Vec::new(),
            vlan_aux: None,
            frames: 1,
            packet: 2,
        },
        ProtocolIdentityObservation {
            protocol: Protocol::Arp,
            role: IdentityRole::AddressClaim,
            source_mac: "02:00:00:00:00:02".into(),
            claimed_mac: Some("02:00:00:00:00:02".into()),
            address: Some(NetworkAddress::Ipv4([192, 0, 2, 1])),
            vlan_tags: Vec::new(),
            vlan_aux: None,
            frames: 1,
            packet: 3,
        },
    ]);
    observed
        .misconfigurations
        .push(MisconfigurationObservation {
            kind: MisconfigurationKind::HsrpWeakAuth,
            packet: 4,
            detail: "weak auth".into(),
        });

    let assessment = assess(&[observed], &Policy::default(), &Quality::default())?;
    assert_eq!(assessment.exposures.len(), MAX_EXPOSURES);
    assert!(
        assessment
            .resource_limits
            .is_reached(ResourceLimit::Exposures)
    );
    assert!(assessment.resource_limits.collection_incomplete());
    assert!(
        assessment
            .exposures
            .iter()
            .any(|e| e.check_id == "ARP-CONFLICT-001" && e.severity == Severity::Medium)
    );
    assert!(
        assessment
            .exposures
            .iter()
            .any(|e| e.check_id == "HSRP-AUTH-001" && e.severity == Severity::High)
    );
    Ok(())
}

#[test]
fn forensics_tracker_avoids_spurious_evidence_limit_and_keeps_counts() -> TestResult {
    let ip_pkt = ipv4_udp(
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
        [192, 0, 2, 1],
        [192, 0, 2, 2],
        (1234, 80),
        b"ok",
        None,
    );
    let arp_pkt = arp_frame([2, 0, 0, 0, 0, 1], [192, 0, 2, 1]);
    let mut padded_8023 = Vec::with_capacity(60);
    padded_8023.extend_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0, 3, 0xaa, 0xaa, 0x03]);
    padded_8023.resize(60, 0);
    let mut unchecked_trailer = ip_pkt.clone();
    unchecked_trailer.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    let mut survey = Survey::with_limits(SurveyLimits::default().with_evidence_references(2)?);
    survey.observe(&captured_fcs(ip_pkt.clone(), None, FcsStatus::Absent)?)?;
    survey.observe(&captured_fcs(arp_pkt.clone(), None, FcsStatus::Absent)?)?;
    // evidence_refs is full (2/2): duplicates, zero padding, and unknown-FCS trailers need no ref
    survey.observe(&captured_fcs(ip_pkt, None, FcsStatus::Absent)?)?;
    survey.observe(&captured_fcs(arp_pkt, None, FcsStatus::Absent)?)?;
    survey.observe(&captured_fcs(padded_8023, None, FcsStatus::Absent)?)?;
    survey.observe(&captured_fcs(unchecked_trailer, None, FcsStatus::Unknown)?)?;

    let report = survey.finish(&Policy::default())?;
    assert!(
        !report
            .resource_limits
            .is_reached(ResourceLimit::EvidenceReferences)
    );
    assert_eq!(
        report.forensics.communications.first().map(|c| c.frames),
        Some(3)
    );
    assert_eq!(
        report.forensics.arp_observations.first().map(|a| a.frames),
        Some(2)
    );
    assert_eq!(report.forensics.trailer_frames_unchecked, 1);

    let mut post_limit = Survey::with_limits(
        SurveyLimits::default()
            .with_forensic_records(1)?
            .with_evidence_references(1)?,
    );
    let ip1 = ipv4_udp(
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
        [192, 0, 2, 1],
        [192, 0, 2, 2],
        (1000, 80),
        b"a",
        None,
    );
    let ip2 = ipv4_udp(
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
        [192, 0, 2, 1],
        [192, 0, 2, 3],
        (1001, 80),
        b"b",
        None,
    );
    post_limit.observe(&captured_fcs(ip1, None, FcsStatus::Absent)?)?;
    post_limit.observe(&captured_fcs(ip2, None, FcsStatus::Absent)?)?;
    let report = post_limit.finish(&Policy::default())?;
    assert!(
        report
            .resource_limits
            .is_reached(ResourceLimit::ForensicRecords)
    );
    assert!(
        !report
            .resource_limits
            .is_reached(ResourceLimit::EvidenceReferences)
    );
    Ok(())
}

#[test]
fn planner_empty_capture_and_stp_root_semantics() -> TestResult {
    let empty_input = PlannerInput::from_interfaces(&[]).with_profile(AssessmentProfile::Full);
    assert!(!empty_input.capture_available());
    let empty_plan = plan_passive(&empty_input, &Policy::default());
    assert_eq!(empty_plan.recommendations, [] as [Recommendation; 0]);

    // TCN-only capture leaves STP-CHANGE-001 NotTested; root-bearing STP makes it Tested
    let mut tcn_only = blank_interface(0);
    tcn_only.stp_frames = 1;
    let tcn_plan = plan_passive(
        &PlannerInput::from_interfaces(&[tcn_only]),
        &Policy::default(),
    );
    let tcn_change = tcn_plan
        .entry("STP-CHANGE-001")
        .ok_or("missing STP-CHANGE-001")?;
    assert!(tcn_change.applicable && tcn_change.coverage == CoverageStatus::NotTested);

    let with_root = root_interface(0);
    let root_plan = plan_passive(
        &PlannerInput::from_interfaces(std::slice::from_ref(&with_root)),
        &Policy::default(),
    );
    assert_eq!(
        root_plan
            .entry("STP-CHANGE-001")
            .ok_or("missing STP-CHANGE-001")?
            .coverage,
        CoverageStatus::Tested
    );

    // StpRootAdvertisement applies only to segments configuring ExpectedStpRoot
    let mixed_policy = Policy {
        schema_version: Some(2),
        segments: Some(BTreeMap::from([
            (
                "stp_seg".into(),
                SegmentExpectations {
                    expected_stp_bridge: Some(BridgeIdentity {
                        priority: 32_768,
                        system_id_extension: 0,
                        mac: "00:11:22:33:44:55".into(),
                    }),
                    ..SegmentExpectations::default()
                },
            ),
            ("other_seg".into(), SegmentExpectations::default()),
        ])),
        ports: Some(vec![
            PortBinding {
                section: 0,
                index: 0,
                segment: "stp_seg".into(),
                role: "access".into(),
            },
            PortBinding {
                section: 0,
                index: 1,
                segment: "other_seg".into(),
                role: "access".into(),
            },
        ]),
        ..Policy::default()
    };
    mixed_policy.validate()?;
    let mixed_plan = plan_passive(
        &PlannerInput::from_interfaces(&[with_root, blank_interface(1)]),
        &mixed_policy,
    );
    let stp_002 = mixed_plan.entry("STP-002").ok_or("missing STP-002")?;
    assert!(
        !stp_002
            .missing_requirements
            .iter()
            .any(|m| m.contains("root-bearing"))
    );
    Ok(())
}

#[test]
fn planner_macsec_and_dot1x_policy_requirements() -> TestResult {
    let policy_for = |protocol: Protocol, disposition: Disposition| Policy {
        schema_version: Some(2),
        segments: Some(BTreeMap::from([(
            "seg".into(),
            SegmentExpectations {
                protocols: BTreeMap::from([(protocol, disposition)]),
                ..SegmentExpectations::default()
            },
        )])),
        ports: Some(vec![PortBinding {
            section: 0,
            index: 0,
            segment: "seg".into(),
            role: "access".into(),
        }]),
        ..Policy::default()
    };
    let standard = PlannerInput::new()
        .with_profile(AssessmentProfile::Standard)
        .with_port_role(PortRole::EndpointAccess);
    assert!(
        !plan_passive(
            &standard,
            &policy_for(Protocol::Dtp, Disposition::Forbidden)
        )
        .entry("MACSEC-001")
        .ok_or("missing MACSEC-001")?
        .applicable
    );
    assert!(
        plan_passive(
            &standard,
            &policy_for(Protocol::Macsec, Disposition::Allowed)
        )
        .entry("MACSEC-001")
        .ok_or("missing MACSEC-001")?
        .applicable
    );

    let dot1x_policy = catalog()
        .iter()
        .find(|d| d.id == "DOT1X-POLICY-001")
        .ok_or("missing DOT1X-POLICY-001")?;
    assert!(dot1x_policy.prerequisites.contains(&Requirement::Capture));
    Ok(())
}

#[test]
fn policy_labels_reject_dot_segments_and_role_preserves_control_evidence() {
    for bad in [".", ".."] {
        let policy = Policy {
            schema_version: Some(2),
            segments: Some(BTreeMap::from([(
                bad.into(),
                SegmentExpectations {
                    allowed_vlans: Some(BTreeSet::from([10])),
                    ..SegmentExpectations::default()
                },
            )])),
            ports: Some(Vec::new()),
            ..Policy::default()
        };
        assert!(policy.validate().is_err(), "label {bad:?} must be rejected");
    }

    // Early VLAN packets must not evict infrastructure/STP evidence in uplink role inference
    let mut uplink = blank_interface(0);
    for vlan_id in 10_u16..22 {
        uplink.vlans.push(VlanObservation {
            tags: vec![(0x8100, vlan_id)],
            packet: u64::from(vlan_id - 9),
        });
    }
    uplink.protocols.push(l2_audit::ProtocolObservation {
        protocol: Protocol::Dtp,
        status: l2_audit::FingerprintStatus::Observed,
        frames: 1,
        packet: 100,
    });
    uplink.stp.push(StpObservation {
        root: BridgeIdentity {
            priority: 32_768,
            system_id_extension: 0,
            mac: "00:11:22:33:44:55".into(),
        },
        version: "Rstp".into(),
        packet: 200,
        frames: 1,
    });
    let inferred = infer_port_role(&uplink);
    assert_eq!(inferred.role, PortRole::SwitchUplink);
    assert!(inferred.evidence_packets.contains(&100));
    assert!(inferred.evidence_packets.contains(&200));
}
