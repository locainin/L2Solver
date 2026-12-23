use super::support::*;
use l2_audit::{Report, ResourceLimit, SurveyLimits};

const fn retained_count(report: &Report) -> usize {
    let f = &report.forensics;
    f.communications.len()
        + f.arp_observations.len()
        + f.arp_changes.len()
        + f.trailing_data.len()
        + f.dns_observations.len()
        + f.dns_matches.len()
        + f.dns_address_uses.len()
}

#[test]
fn dns_message_evidence_and_shared_forensic_limits() -> TestResult {
    assert!(SurveyLimits::default().with_dns_messages(0).is_err());
    assert!(SurveyLimits::default().with_dns_messages(4096).is_ok());
    assert!(SurveyLimits::default().with_dns_messages(4097).is_err());

    let msg_lim = assess_limit_frames(
        SurveyLimits::default().with_dns_messages(1)?,
        [std_query(70)?, std_ans(70)?, use_ip(CLIENT, ANSWER)?],
    )?;
    let f = &msg_lim.forensics;
    assert_eq!(
        (
            f.dns_candidates_seen,
            f.dns_messages_parsed,
            f.dns_observations.len()
        ),
        (2, 2, 1)
    );
    assert!(f.dns_matches.is_empty() && f.dns_address_uses.is_empty());
    assert_limited(&msg_lim, ResourceLimit::DnsMessages);

    let ev_lim = assess_limit_frames(
        SurveyLimits::default().with_evidence_references(2)?,
        [std_query(72)?, std_ans(72)?, use_ip(CLIENT, ANSWER)?],
    )?;
    assert_eq!(
        (
            ev_lim.evidence_refs.len(),
            ev_lim.forensics.dns_matches.len()
        ),
        (2, 1)
    );
    assert!(ev_lim.forensics.dns_address_uses.is_empty());
    assert_limited(&ev_lim, ResourceLimit::EvidenceReferences);

    let one = assess_limit_frames(
        SurveyLimits::default().with_forensic_records(1)?,
        [std_query(71)?, std_resp(71, &[])?],
    )?;
    assert_eq!(one.forensics.dns_observations.len(), 1);
    assert!(one.forensics.dns_matches.is_empty() && retained_count(&one) <= 1);
    assert_limited(&one, ResourceLimit::ForensicRecords);

    let seven = assess_limit_frames(
        SurveyLimits::default().with_forensic_records(7)?,
        [
            std_query(73)?,
            std_ans(73)?,
            use_ip(CLIENT, ANSWER)?,
            use_ip(OTHER_CLIENT, ANSWER)?,
        ],
    )?;
    let f = &seven.forensics;
    assert_eq!((f.communications.len(), f.dns_observations.len()), (3, 2));
    assert_eq!(
        (
            f.dns_matches.len(),
            f.dns_address_uses.len(),
            retained_count(&seven)
        ),
        (1, 1, 7)
    );
    assert!(
        seven
            .resource_limits
            .is_reached(ResourceLimit::ForensicRecords)
    );
    Ok(())
}

#[test]
fn omitted_messages_stop_new_links_but_preserve_history() -> TestResult {
    let report = assess_limit_frames(
        SurveyLimits::default().with_dns_messages(3)?,
        [
            std_query(1)?,
            std_ans(1)?,
            std_query(2)?,
            // Both responses are omitted while an earlier answer still awaits use
            std_ans(2)?,
            std_ans(2)?,
            use_ip(CLIENT, ANSWER)?,
        ],
    )?;
    assert_limited(&report, ResourceLimit::DnsMessages);
    let f = &report.forensics;
    assert_eq!((f.dns_candidates_seen, f.dns_messages_parsed), (5, 5));
    assert_eq!(
        f.dns_observations
            .iter()
            .map(|o| o.packet)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(f.dns_matches.len(), 1);
    let retained = at(&f.dns_matches, 0)?;
    assert_eq!(
        (retained.query_packet, retained.response_packet),
        (Some(1), 2)
    );
    assert_empty(&f.dns_address_uses);
    Ok(())
}

#[test]
fn reused_query_keeps_independent_first_uses() -> TestResult {
    let report = assess_frames([
        std_query(1)?,
        std_ans(1)?,
        use_ip(CLIENT, ANSWER)?,
        std_query(1)?,
        std_ans(1)?,
        use_ip(OTHER_CLIENT, ANSWER)?,
        use_ip(CLIENT, ANSWER)?,
        use_ip(OTHER_CLIENT, ANSWER)?,
    ])?;
    let uses = report
        .forensics
        .dns_address_uses
        .iter()
        .map(|u| {
            (
                u.query_packet,
                u.response_packet,
                u.packet,
                u.client_matches_requester,
            )
        })
        .collect::<Vec<_>>();
    // Packet six completes the first pair while the second still needs its requester
    assert_eq!(
        uses,
        [
            (1, 2, 3, true),
            (1, 2, 6, false),
            (4, 5, 6, false),
            (4, 5, 7, true)
        ]
    );
    Ok(())
}
