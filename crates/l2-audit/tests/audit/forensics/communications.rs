use super::support::*;
use l2_discovery::NetworkAddress;

#[test]
fn repeated_rows_keep_key_order_and_first_packet_at_capacity() -> TestResult {
    let report = assess_limit_frames(
        l2_audit::SurveyLimits::default().with_forensic_records(32)?,
        (1..=32)
            .rev()
            .chain(1..=33)
            .chain([1])
            .map(|n| traffic(SECOND_MAC, [192, 0, 2, n])),
    )?;
    let rows = &report.forensics.communications;
    assert_eq!(rows.len(), 32);
    for (row, n) in rows.iter().zip(1..=32) {
        assert_eq!(row.destination, NetworkAddress::Ipv4([192, 0, 2, n]));
        assert_eq!(row.packet, u64::from(33 - n));
        assert_eq!(row.frames, if n == 1 { 3 } else { 2 });
    }
    assert_limited(&report, l2_audit::ResourceLimit::ForensicRecords);
    Ok(())
}

#[test]
fn repeated_rows_keep_distinct_addresses_and_scopes() -> TestResult {
    let base = traffic(SECOND_MAC, ADDRESS);
    let mut ipv6 = vec![0x60, 0, 0, 0, 0, 0, 59, 64];
    ipv6.extend_from_slice(&[0; 32]);
    let rows = [
        base.clone(),
        traffic(FIRST_MAC, ADDRESS),
        tagged(&base, 2)?,
        tagged(&base, 3)?,
        traffic(SECOND_MAC, [192, 0, 2, 2]),
        ethernet(CLIENT_MAC, SECOND_MAC, 0x86dd, &ipv6),
    ];
    let report = assess_frames(rows.iter().chain(rows.iter().rev()).cloned())?;
    let communications = &report.forensics.communications;
    assert_eq!(communications.len(), rows.len());
    assert!(communications.iter().all(|entry| entry.frames == 2));
    Ok(())
}

#[test]
fn ordinary_traffic_vlan_scopes_and_unparsed_ip() -> TestResult {
    let pkt = cap(traffic(SECOND_MAC, ADDRESS), 0)?;
    let rep = assess([pkt.clone(), pkt])?;
    let c = rep
        .forensics
        .communications
        .first()
        .ok_or("missing communication")?;
    assert_eq!(c.source, NetworkAddress::Ipv4([192, 0, 2, 3]));
    assert_eq!(c.destination, NetworkAddress::Ipv4(ADDRESS));
    assert_eq!(c.source_mac, "02:00:00:00:00:03");
    assert_eq!(c.destination_mac, "02:00:00:00:00:02");
    assert_eq!((c.ports, c.protocol, c.frames), (Some((12345, 443)), 17, 2));
    assert_eq!(
        (rep.forensics.ip_frames_seen, rep.forensics.ip_frames_parsed),
        (2, 2)
    );
    assert_evidence(&rep, &[c.packet]);
    assert!(rep.findings.is_empty());

    let bytes = traffic(SECOND_MAC, ADDRESS);
    let scoped = assess([
        cap(tagged(&bytes, 20)?, 0)?,
        cap(tagged(&bytes, 0xb014)?, 0)?,
        cap(tagged(&bytes, 20)?, 1)?,
    ])?;
    assert_eq!(scoped.forensics.communications.len(), 2);
    let first = scoped
        .forensics
        .communications
        .first()
        .ok_or("missing communication")?;
    assert_eq!(first.scope.vlan_ids, [(0x8100, 20)]);
    assert_eq!(first.frames, 2);

    let membership = assess_frames([bytes.clone(), tagged(&bytes, 0)?, tagged(&bytes, 1)?])?;
    assert_eq!(membership.forensics.communications.len(), 3);

    let mut invalid = bytes.clone();
    *invalid.get_mut(14).ok_or("short fixture")? = 0x44;
    let mut truncated = bytes;
    truncated.pop();
    let bad = assess_frames([invalid, truncated])?;
    assert_empty(&bad.forensics.communications);
    assert_eq!(
        (bad.forensics.ip_frames_seen, bad.forensics.ip_frames_parsed),
        (2, 0)
    );
    assert!(!bad.collection_complete());
    Ok(())
}

#[test]
fn scope_keeps_unmarked_and_priority_tagged_traffic_separate() -> TestResult {
    use l2_capture::{FcsStatus, VlanAuxData};

    // Exercise table lookups after multiple source scopes have been observed
    let bytes = traffic(SECOND_MAC, ADDRESS);
    let aux = Some(VlanAuxData {
        tpid: 0x8100,
        tci: 0,
    });
    let packets = [
        cap(bytes.clone(), 0)?,
        cap(bytes.clone(), 1)?,
        cap_meta(bytes.clone(), (1, 0), None, FcsStatus::Unknown)?,
        cap(tagged(&bytes, 0)?, 0)?,
        cap_meta(bytes.clone(), (0, 0), aux, FcsStatus::Unknown)?,
        cap_meta(tagged(&bytes, 0)?, (0, 0), aux, FcsStatus::Unknown)?,
    ];
    let report = assess(packets.iter().chain(packets.iter().rev()).cloned())?;
    let rows = &report.forensics.communications;
    assert_eq!(rows.len(), packets.len());
    assert!(rows.iter().all(|row| row.frames == 2));
    Ok(())
}
