use super::support::*;
use l2_audit::{ForensicReport, ForensicScope, ForensicTracker, ResourceLimitStatus};
use l2_capture::{CapturedFrame, InterfaceId};
use l2_discovery::link::decode_network_frame;

#[path = "../../../../../../tests/fixtures/cooked.rs"]
mod fixture;
use fixture::cooked;

fn run_cooked(frames: &[CapturedFrame]) -> FixRes<ForensicReport> {
    let mut tracker = ForensicTracker::new(128, 128);
    let mut status = ResourceLimitStatus::default();
    for (idx, frame) in frames.iter().enumerate() {
        let env = decode_network_frame(frame.metadata().link_type(), frame.bytes())
            .ok_or("missing cooked envelope")?;
        tracker.observe_network(frame, &env, u64::try_from(idx + 1)?, true, &mut status);
    }
    Ok(tracker.finish())
}

#[test]
fn cooked_dns_scopes_and_isolation() -> TestResult {
    let (q73, r73) = (std_query(73)?, std_resp(73, &[])?);
    let iface = InterfaceId {
        section: 4,
        index: 9,
    };
    for (ver, hdr) in [(113, 16), (276, 20)] {
        let rep = run_cooked(&[cooked(&q73, ver, iface, 67)?, cooked(&r73, ver, iface, 67)?])?;
        assert!(rep.communications.is_empty() && rep.arp_observations.is_empty());
        assert_eq!((rep.ip_frames_seen, rep.ip_frames_parsed), (2, 2));
        assert_eq!(
            (rep.dns_messages_parsed, rep.dns_observations.len()),
            (2, 2)
        );
        let obs = at(&rep.dns_observations, 0)?;
        assert_eq!((obs.scope.section, obs.scope.interface), (4, 9));
        assert_eq!(obs.scope.cooked_ifindex, (ver == 276).then_some(67));
        assert_empty(&obs.scope.vlan_ids);
        assert_eq!(obs.payload_offset, hdr + 28);
        assert_eq!(at(&rep.dns_matches, 0)?.query_packet, Some(1));
    }

    let frame = cap(std_query(74)?, 2)?;
    let scope = ForensicScope::new(frame.metadata(), &l2_core::decode(frame.bytes())?);
    assert_eq!(
        serde_json::to_value(scope)?,
        serde_json::json!({ "section": 0, "interface": 2, "vlan_ids": [], "vlan_aux": null })
    );

    let (q75, r75) = (std_query(75)?, std_resp(75, &[])?);
    let rep = run_cooked(&[
        cooked(
            &q75,
            276,
            InterfaceId {
                section: 1,
                index: 2,
            },
            7,
        )?,
        cooked(
            &r75,
            276,
            InterfaceId {
                section: 1,
                index: 2,
            },
            8,
        )?,
        cooked(
            &r75,
            276,
            InterfaceId {
                section: 1,
                index: 3,
            },
            7,
        )?,
        cooked(
            &r75,
            276,
            InterfaceId {
                section: 2,
                index: 2,
            },
            7,
        )?,
    ])?;
    assert_eq!(rep.dns_matches.len(), 3);
    assert!(
        rep.dns_matches
            .iter()
            .all(|item| item.query_packet.is_none())
    );
    Ok(())
}
