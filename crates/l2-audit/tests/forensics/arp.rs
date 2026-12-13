use super::support::*;
use l2_capture::{FcsStatus, VlanAuxData};

#[test]
fn claim_change_and_reversions_keep_capture_order() -> TestResult {
    let report = assess_frames([
        arp(FIRST_MAC, FIRST_MAC, ADDRESS),
        arp(SECOND_MAC, SECOND_MAC, ADDRESS),
        traffic(SECOND_MAC, ADDRESS),
    ])?;
    let c = report
        .forensics
        .arp_changes
        .first()
        .ok_or("missing ARP change")?;
    assert_eq!(c.previous_mac, "02:00:00:00:00:01");
    assert_eq!(c.claimed_mac, "02:00:00:00:00:02");
    assert_eq!(
        (c.previous_packet, c.packet, c.followup_packet),
        (1, 2, Some(3))
    );
    assert_evidence(&report, &[1, 2, 3]);
    assert!(report.findings.is_empty());

    let rev = assess_frames([
        arp(FIRST_MAC, FIRST_MAC, ADDRESS),
        arp(FIRST_MAC, FIRST_MAC, ADDRESS),
        arp(SECOND_MAC, SECOND_MAC, ADDRESS),
        arp(FIRST_MAC, FIRST_MAC, ADDRESS),
        traffic(SECOND_MAC, ADDRESS),
        traffic(FIRST_MAC, ADDRESS),
    ])?;
    assert_eq!(rev.forensics.arp_changes.len(), 2);
    let c0 = rev.forensics.arp_changes.first().ok_or("first change")?;
    let c1 = rev.forensics.arp_changes.get(1).ok_or("second change")?;
    assert_eq!(
        (c0.previous_packet, c0.packet, c0.followup_packet),
        (1, 3, None)
    );
    assert_eq!(
        (c1.previous_packet, c1.packet, c1.followup_packet),
        (3, 4, Some(6))
    );
    assert_evidence(&rev, &[1, 3, 4, 6]);
    Ok(())
}

#[test]
fn probes_invalid_and_reserved_vlan_never_changes() -> TestResult {
    let probes = assess_frames([
        arp(FIRST_MAC, FIRST_MAC, [0; 4]),
        arp(SECOND_MAC, SECOND_MAC, [0; 4]),
        arp(FIRST_MAC, [0xff; 6], ADDRESS),
        arp(SECOND_MAC, SECOND_MAC, ADDRESS),
    ])?;
    assert_eq!(probes.forensics.arp_observations.len(), 4);
    assert_empty(&probes.forensics.arp_changes);
    assert_empty(&probes.network_model.address_conflicts);

    // Raw claims remain available even when a VLAN identifier cannot name valid membership
    let reserved = assess_frames([
        tagged(&arp(FIRST_MAC, FIRST_MAC, ADDRESS), 0x0fff)?,
        tagged(&arp(SECOND_MAC, SECOND_MAC, ADDRESS), 0xafff)?,
        tagged(&traffic(SECOND_MAC, ADDRESS), 0x0fff)?,
    ])?;
    assert_eq!(reserved.forensics.arp_observations.len(), 2);
    assert_empty(&reserved.forensics.arp_changes);
    assert_empty(&reserved.network_model.address_conflicts);
    Ok(())
}

#[test]
fn scope_auxiliary_vlan_and_outer_source_distinct() -> TestResult {
    let scoped = assess([
        cap(arp(FIRST_MAC, FIRST_MAC, ADDRESS), 0)?,
        cap(arp(SECOND_MAC, SECOND_MAC, ADDRESS), 0)?,
        cap(traffic(SECOND_MAC, ADDRESS), 1)?,
        cap(tagged(&traffic(SECOND_MAC, ADDRESS), 20)?, 0)?,
        cap(traffic(FIRST_MAC, ADDRESS), 0)?,
        cap(traffic(SECOND_MAC, [192, 0, 2, 99]), 0)?,
    ])?;
    assert_eq!(scoped.forensics.arp_changes.len(), 1);
    assert_eq!(
        scoped
            .forensics
            .arp_changes
            .first()
            .ok_or("change")?
            .followup_packet,
        None
    );

    let aux = Some(VlanAuxData {
        tpid: 0x8100,
        tci: 20,
    });
    let aux_rep = assess([
        cap(arp(FIRST_MAC, FIRST_MAC, ADDRESS), 0)?,
        cap_meta(
            arp(SECOND_MAC, SECOND_MAC, ADDRESS),
            (0, 0),
            aux,
            FcsStatus::Unknown,
        )?,
    ])?;
    assert_empty(&aux_rep.forensics.arp_changes);
    assert_empty(&aux_rep.network_model.address_conflicts);
    assert!(
        aux_rep
            .forensics
            .arp_observations
            .iter()
            .any(|o| o.scope.vlan_aux == Some((0x8100, 20)))
    );

    let outer = assess_frames([arp(FIRST_MAC, SECOND_MAC, ADDRESS)])?;
    let obs = outer
        .forensics
        .arp_observations
        .first()
        .ok_or("ARP observation")?;
    assert_eq!(obs.source_mac, "02:00:00:00:00:01");
    assert_eq!(obs.sender_mac, "02:00:00:00:00:02");
    Ok(())
}
