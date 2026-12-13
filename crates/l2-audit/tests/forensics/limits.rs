use super::support::*;
use l2_audit::{ResourceLimit, SurveyLimits};
use l2_capture::FcsStatus;

#[test]
fn shared_forensic_record_limits() -> TestResult {
    assert!(SurveyLimits::default().with_forensic_records(0).is_err());
    assert!(
        SurveyLimits::default()
            .with_forensic_records(65_536)
            .is_ok()
    );
    assert!(
        SurveyLimits::default()
            .with_forensic_records(65_537)
            .is_err()
    );

    let single = assess_limit_frames(
        SurveyLimits::default().with_forensic_records(1)?,
        [traffic(SECOND_MAC, ADDRESS), traffic(FIRST_MAC, ADDRESS)],
    )?;
    assert_eq!(
        (single.forensics.communications.len(), single.quality.frames),
        (1, 2)
    );
    assert_limited(&single, ResourceLimit::ForensicRecords);

    let mut trailer_frame = traffic(SECOND_MAC, ADDRESS);
    trailer_frame.extend_from_slice(&[0, 0x55, 0xaa, 0]);
    let shared = assess_with(
        SurveyLimits::default().with_forensic_records(5)?,
        [
            cap(arp(FIRST_MAC, FIRST_MAC, ADDRESS), 0)?,
            cap(arp(SECOND_MAC, SECOND_MAC, ADDRESS), 0)?,
            cap_fcs(trailer_frame, FcsStatus::Absent)?,
            cap(traffic(FIRST_MAC, [192, 0, 2, 99]), 0)?,
        ],
    )?;
    let f = &shared.forensics;
    assert_eq!((f.communications.len(), f.arp_observations.len()), (1, 2));
    assert_eq!((f.arp_changes.len(), f.trailing_data.len()), (1, 1));
    assert_limited(&shared, ResourceLimit::ForensicRecords);
    assert_evidence(&shared, &[1, 2, 3]);
    Ok(())
}

#[test]
fn saturation_stops_chains_and_unretained_proofs() -> TestResult {
    let sat = assess_limit_frames(
        SurveyLimits::default().with_forensic_records(3)?,
        [
            arp(FIRST_MAC, FIRST_MAC, ADDRESS),
            arp(SECOND_MAC, SECOND_MAC, ADDRESS),
            arp(CLIENT_MAC, CLIENT_MAC, ADDRESS),
            traffic(SECOND_MAC, ADDRESS),
        ],
    )?;
    assert_eq!(
        sat.forensics
            .arp_changes
            .first()
            .ok_or("missing change")?
            .followup_packet,
        None
    );
    assert!(
        sat.resource_limits
            .is_reached(ResourceLimit::ForensicRecords)
    );
    assert_evidence(&sat, &[1, 2]);

    // A packet without a retained reference cannot become the proof for a later event
    let no_ref = assess_limit_frames(
        SurveyLimits::default().with_evidence_references(2)?,
        [
            arp(FIRST_MAC, FIRST_MAC, ADDRESS),
            arp(SECOND_MAC, SECOND_MAC, ADDRESS),
            traffic(SECOND_MAC, ADDRESS),
        ],
    )?;
    assert_eq!(
        no_ref
            .forensics
            .arp_changes
            .first()
            .ok_or("missing change")?
            .followup_packet,
        None
    );
    assert_empty(&no_ref.forensics.communications);
    assert_eq!(
        (
            no_ref.forensics.ip_frames_parsed,
            no_ref.evidence_refs.len()
        ),
        (1, 2)
    );
    assert_limited(&no_ref, ResourceLimit::EvidenceReferences);
    Ok(())
}
