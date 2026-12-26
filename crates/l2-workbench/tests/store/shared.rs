use super::{fragments, frames, ingest_frames as ingest, temp_store, vlan};
use crate::support::TestResult;
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, LinkType, TimestampResolution,
    TimestampSource,
};
use l2_pcap::{InterfaceConfig, PcapNgWriter};
use l2_workbench::store::{
    SharedFactKind, SharedGroup, SharedGroupCursor, SharedOccurrence, SharedOccurrenceCursor,
    SharedWarning, Store,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Cursor};

fn private_ip_frame(payload: &[u8]) -> TestResult<CapturedFrame> {
    let frame = frames::tcp(false, 1, 0x18, payload)?;
    let mut bytes = frame.bytes().to_vec();
    bytes
        .get_mut(26..30)
        .ok_or("missing IPv4 source")?
        .copy_from_slice(&[10, 0, 0, 7]);
    bytes
        .get_mut(30..34)
        .ok_or("missing IPv4 destination")?
        .copy_from_slice(&[10, 0, 0, 8]);
    Ok(CapturedFrame::new(bytes, frame.metadata().clone())?)
}

fn packet_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn dns_message(name: &[u8]) -> Vec<u8> {
    let mut message = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    message.extend_from_slice(name);
    message.extend_from_slice(&[0, 1, 0, 1]);
    message
}

fn dns_query(name: &[u8]) -> TestResult<CapturedFrame> {
    let msg = dns_message(name);
    let mut udp = vec![0xab, 0xc0, 0, 53];
    udp.extend_from_slice(&u16::try_from(8 + msg.len())?.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(&msg);
    fragments::fragment(0, &udp)
}

fn unknown_link_capture(frame: &CapturedFrame) -> TestResult<Vec<u8>> {
    let src = frame.metadata();
    let link_type = LinkType::Unknown(999);
    let ts = CaptureTimestamp::new(
        1,
        TimestampResolution::MICROSECOND,
        0,
        TimestampSource::CaptureFile,
    );
    let meta = CaptureMetadata::new(
        src.interface(),
        src.original_len(),
        None,
        Some(ts),
        src.direction(),
        src.vlan(),
        src.fcs(),
    )
    .with_link_type(link_type);
    let unknown_frame = CapturedFrame::new(frame.bytes().to_vec(), meta)?;
    let cfg = InterfaceConfig::new_with_link_type(
        link_type,
        65_535,
        TimestampResolution::MICROSECOND,
        0,
        src.fcs(),
    )?;
    let mut writer = PcapNgWriter::new(Vec::new(), 1_048_576)?;
    writer.add_interface_and_write_frame(src.interface(), cfg, &unknown_frame)?;
    writer.finish()?;
    Ok(writer.into_inner())
}

fn groups(store: &Store) -> TestResult<Vec<SharedGroup>> {
    let mut values = Vec::new();
    store.visit_shared_groups(None, None, |g| {
        values.push(g);
        Ok(())
    })?;
    Ok(values)
}

fn occurrences(
    store: &Store,
    kind: SharedFactKind,
    key: &[u8],
    after: Option<&SharedOccurrenceCursor>,
    limit: Option<u64>,
) -> TestResult<Vec<SharedOccurrence>> {
    let mut out = Vec::new();
    store.visit_shared_occurrences(kind, key, after, limit, |occ| {
        out.push(occ);
        Ok(())
    })?;
    Ok(out)
}

fn group_for<'a>(
    groups: &'a [SharedGroup],
    kind: SharedFactKind,
    key: &[u8],
) -> Option<&'a SharedGroup> {
    groups.iter().find(|g| g.kind == kind && g.key == key)
}

fn scope_vlan(occ: &SharedOccurrence) -> TestResult<u64> {
    occ.scope
        .as_ref()
        .and_then(|s| s.pointer("/vlan_ids/0/1"))
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "occurrence scope lacks VLAN ID".into())
}

fn assert_dns_range(store: &Store, occ: &SharedOccurrence, expected: &[u8]) -> TestResult {
    let packet = store.packet(&occ.source_id, occ.packet)?;
    let frame = store.frame(&occ.source_id, occ.packet)?;
    let offset = frame
        .bytes()
        .windows(expected.len())
        .position(|w| w == expected)
        .ok_or("DNS payload not found in original packet bytes")?;
    let abs = packet
        .range
        .offset
        .checked_add(u64::try_from(offset)?)
        .ok_or("offset overflow")?;
    assert_eq!(
        (occ.range.offset, occ.range.length),
        (abs, u64::try_from(expected.len())?)
    );
    let end = offset
        .checked_add(expected.len())
        .ok_or("frame range overflow")?;
    assert_eq!(frame.bytes().get(offset..end), Some(expected));
    Ok(())
}

#[test]
fn shared_literal_without_claiming_identity() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    ingest(
        &mut store,
        "first",
        &[vlan(&private_ip_frame(b"first")?, 7)?],
    )?;
    ingest(
        &mut store,
        "second",
        &[vlan(&private_ip_frame(b"second")?, 8)?],
    )?;

    let indexed = groups(&store)?;
    let group = group_for(&indexed, SharedFactKind::IpAddress, &[10, 0, 0, 7])
        .ok_or("missing literal source-address group")?;
    assert_eq!((group.source_count, group.occurrence_count), (2, 2));
    assert!(
        group
            .warnings
            .contains(&SharedWarning::PrivateAddressAcrossSources)
    );
    assert!(
        group
            .warnings
            .contains(&SharedWarning::MultipleCaptureLocalScopes)
    );
    assert_eq!(
        serde_json::to_value(group)?.get("key"),
        Some(&serde_json::json!("0a000007"))
    );

    let occs = occurrences(&store, group.kind, &group.key, None, None)?;
    assert_eq!(occs.len(), 2);
    assert!(occs.iter().all(|o| o.scope.is_some() && o.range.length > 0));
    let first = occs.first().ok_or("missing first IP occurrence")?;
    let second = occs.get(1).ok_or("missing second IP occurrence")?;
    assert_eq!(first.range.packet, Some(1));
    assert_ne!(first.source_id, second.source_id);
    assert_eq!((scope_vlan(first)?, scope_vlan(second)?), (7, 8));
    Ok(())
}

#[test]
fn canonical_dns_variants_and_non_ascii_label_distinction() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let first_name = b"\x07ExAmPlE\x07invalid\x00";
    let second_name = b"\x07example\x07INVALID\x00";
    let first = ingest(&mut store, "first-query", &[dns_query(first_name)?])?;
    let second = ingest(&mut store, "second-query", &[dns_query(second_name)?])?;
    ingest(&mut store, "first-byte", &[dns_query(b"\x01\xc0\x00")?])?;
    ingest(&mut store, "second-byte", &[dns_query(b"\x01\xe0\x00")?])?;

    let indexed = groups(&store)?;
    let group = group_for(
        &indexed,
        SharedFactKind::DnsQuestion,
        b"\x07example\x07invalid\x00",
    )
    .ok_or("missing canonical DNS question group")?;
    assert_eq!(
        (
            group.source_count,
            group.occurrence_count,
            group.warnings.len()
        ),
        (2, 2, 0)
    );
    assert!(group_for(&indexed, SharedFactKind::DnsQuestion, b"\x01\xc0\x00").is_none());
    assert!(group_for(&indexed, SharedFactKind::DnsQuestion, b"\x01\xe0\x00").is_none());

    let occs = occurrences(&store, group.kind, &group.key, None, None)?;
    for (source_id, name) in [
        (first.source_id.as_str(), first_name.as_slice()),
        (second.source_id.as_str(), second_name.as_slice()),
    ] {
        let occ = occs
            .iter()
            .find(|v| v.source_id == source_id)
            .ok_or("missing DNS question occurrence")?;
        assert_dns_range(&store, occ, &dns_message(name))?;
    }
    Ok(())
}

#[test]
fn packet_after_dns_uses_its_own_range_and_scope() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let name = b"\x07example\x00";
    let next = vlan(&private_ip_frame(b"second")?, 8)?;
    let key = packet_digest(next.bytes());
    let source = ingest(&mut store, "mixed", &[dns_query(name)?, next])?;

    let questions = occurrences(&store, SharedFactKind::DnsQuestion, name, None, None)?;
    let question = questions.first().ok_or("missing question")?;
    assert_eq!(question.packet, 1);
    assert_dns_range(&store, question, &dns_message(name))?;
    let expected = store.packet(&source.source_id, 2)?.range;
    for (kind, value) in [
        (SharedFactKind::PacketBytes, key.as_slice()),
        (SharedFactKind::IpAddress, &[10, 0, 0, 7][..]),
        (SharedFactKind::IpAddress, &[10, 0, 0, 8][..]),
    ] {
        let rows = occurrences(&store, kind, value, None, None)?;
        let row = rows.first().ok_or("missing packet fact")?;
        assert_eq!(row.range, expected);
        assert_eq!(scope_vlan(row)?, 8);
    }
    store.verify_sources()?;
    Ok(())
}

#[test]
fn shared_unavailable_scope_and_empty_cursor_key() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let common = private_ip_frame(b"same packet bytes")?;
    ingest(&mut store, "ethernet", std::slice::from_ref(&common))?;
    store.ingest("unknown-link", Cursor::new(unknown_link_capture(&common)?))?;

    let indexed = groups(&store)?;
    let group = group_for(
        &indexed,
        SharedFactKind::PacketBytes,
        &packet_digest(common.bytes()),
    )
    .ok_or("missing shared packet-byte group")?;
    assert!(
        group
            .warnings
            .contains(&SharedWarning::CaptureScopeUnavailable)
    );
    assert!(
        !group
            .warnings
            .contains(&SharedWarning::MultipleCaptureLocalScopes)
    );

    let bad_cursor = SharedGroupCursor {
        kind: SharedFactKind::DnsQuestion,
        key: Vec::new(),
    };
    assert!(
        store
            .visit_shared_groups(Some(&bad_cursor), Some(1), |_| Ok(()))
            .is_err()
    );
    Ok(())
}

#[test]
fn identical_packet_equality_and_pagination() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let common = private_ip_frame(b"same bytes")?;
    let diff_a = private_ip_frame(b"different a")?;
    let diff_b = private_ip_frame(b"different b")?;
    let diff_a_digest = packet_digest(diff_a.bytes());
    ingest(&mut store, "first", &[common.clone(), diff_a])?;
    ingest(&mut store, "second", &[common.clone(), diff_b])?;

    let digest = packet_digest(common.bytes());
    let indexed = groups(&store)?;
    let group = group_for(&indexed, SharedFactKind::PacketBytes, &digest)
        .ok_or("missing identical packet-byte group")?;
    assert_eq!((group.source_count, group.occurrence_count), (2, 2));
    assert!(
        group
            .warnings
            .contains(&SharedWarning::CaptureBytesMayBeCorrelated)
    );
    assert!(group_for(&indexed, SharedFactKind::PacketBytes, &diff_a_digest).is_none());

    let occs = occurrences(&store, group.kind, &group.key, None, None)?;
    let common_len = u64::try_from(common.bytes().len())?;
    assert_eq!(occs.len(), 2);
    assert!(
        occs.iter()
            .all(|o| o.range.length == common_len && o.range.offset == 40)
    );

    // Repeated occurrences paginate cleanly across cursors
    let (_t2, mut s2) = temp_store()?;
    let rep = private_ip_frame(b"repeat")?;
    for (label, unique) in [
        ("first", private_ip_frame(b"unique first")?),
        ("second", private_ip_frame(b"unique second")?),
    ] {
        ingest(&mut s2, label, &[rep.clone(), rep.clone(), unique])?;
    }
    let all = groups(&s2)?;
    let rep_group = group_for(
        &all,
        SharedFactKind::PacketBytes,
        &packet_digest(rep.bytes()),
    )
    .ok_or("missing repeated packet group")?;
    assert_eq!(rep_group.occurrence_count, 4);

    let first_g = all.first().ok_or("missing first shared group")?;
    let mut next = Vec::new();
    let gc = SharedGroupCursor {
        kind: first_g.kind,
        key: first_g.key.clone(),
    };
    s2.visit_shared_groups(Some(&gc), Some(1), |g| {
        next.push(g);
        Ok(())
    })?;
    assert_eq!(next.first(), all.get(1));

    let p1 = occurrences(&s2, rep_group.kind, &rep_group.key, None, Some(2))?;
    assert_eq!(p1.len(), 2);
    let last = p1.last().ok_or("missing first page row")?;
    let after = SharedOccurrenceCursor {
        source_id: last.source_id.clone(),
        packet: last.packet,
    };
    let p2 = occurrences(&s2, rep_group.kind, &rep_group.key, Some(&after), Some(2))?;
    assert_eq!(p2.len(), 2);
    let refs: BTreeSet<_> = p1
        .iter()
        .chain(&p2)
        .map(|o| {
            assert!(o.packet > 0);
            (o.source_id.clone(), o.packet)
        })
        .collect();
    assert_eq!(refs.len(), 4);
    Ok(())
}

#[test]
fn integrity_verification_facts_retained_packets() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    ingest(&mut store, "source", &[private_ip_frame(b"verify")?])?;
    store.verify_sources()?;
    let conn = rusqlite::Connection::open(tmp.path().join("index.sqlite"))?;
    conn.execute(
        "UPDATE shared_facts SET fact_key=X'00000000' WHERE kind='ip_address' AND fact_key=X'0a000007'",
        [],
    )?;
    assert!(store.verify_sources().is_err());
    Ok(())
}

#[test]
fn verification_rejects_duplicate_rows_in_a_rebuilt_table() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    ingest(&mut store, "source", &[private_ip_frame(b"verify")?])?;
    let conn = super::open_db(tmp.path())?;
    // An imported copy can have all the right values but lack the original primary key
    conn.execute_batch(
        "ALTER TABLE shared_facts RENAME TO original_facts;
         CREATE TABLE shared_facts AS SELECT * FROM original_facts;
         INSERT INTO shared_facts SELECT * FROM original_facts WHERE kind='packet_bytes';",
    )?;
    let error = store
        .verify_sources()
        .err()
        .ok_or("accepted duplicate facts")?;
    assert!(
        error
            .to_string()
            .contains("indexed shared_facts facts disagree")
    );
    conn.execute_batch(
        "DROP TABLE shared_facts;
         ALTER TABLE original_facts RENAME TO shared_facts;",
    )?;
    store.verify_sources()?;
    Ok(())
}

#[test]
fn verification_rejects_missing_extra_and_changed_facts() -> TestResult {
    // Change one row at a time, including a nullable column outside the primary key
    for change in [
        "UPDATE shared_facts SET scope=NULL WHERE kind='packet_bytes'",
        "UPDATE shared_facts SET length=length+1 WHERE kind='packet_bytes'",
        "INSERT INTO shared_facts SELECT kind,zeroblob(32),source,packet,scope,offset,length
         FROM shared_facts WHERE kind='packet_bytes'",
        "DELETE FROM shared_facts WHERE kind='packet_bytes'",
    ] {
        let (tmp, mut store) = temp_store()?;
        ingest(&mut store, "source", &[private_ip_frame(b"verify")?])?;
        let conn = super::open_db(tmp.path())?;
        assert_eq!(conn.execute(change, [])?, 1);
        let error = store
            .verify_sources()
            .err()
            .ok_or("accepted changed fact set")?;
        assert!(
            error
                .to_string()
                .contains("indexed shared_facts facts disagree")
        );
    }
    Ok(())
}
