use crate::support::{captures as support, tcp as frames};
use l2_capture::CapturedFrame;

use super::*;
use l2_workbench::{
    sha256,
    store::{Options, Store},
};
use std::io::{Cursor, Seek, SeekFrom, Write};
use support::capture;

#[test]
fn index_exact_original_ranges_reopen() -> TestResult {
    let (temp, mut store) = temp_store()?;
    let pkts = [
        frames::tcp(false, 100, 2, b"")?,
        frames::tcp(false, 101, 0x10, b"hello")?,
    ];
    let bytes = capture(&pkts)?;
    let source = store.ingest("capture.pcap", Cursor::new(&bytes))?;
    assert_eq!(source.source_id, format!("sha256:{}", sha256(&bytes)));
    assert_eq!(
        (source.packets, source.bytes),
        (2, u64::try_from(bytes.len())?)
    );
    assert_eq!(store.inventory()?.flows, 1);
    drop(store);

    let store = Store::open(temp.path(), Options::default())?;
    let packet = store.packet(&source.source_id, 2)?;
    let f0_len = u64::try_from(pkts.first().ok_or("missing frame")?.bytes().len())?;
    assert_eq!(
        (packet.range.offset, packet.range.packet),
        (56 + f0_len, Some(2))
    );
    assert_eq!(
        store.frame(&source.source_id, 2)?.bytes(),
        pkts.last().ok_or("missing frame")?.bytes()
    );
    store.verify_sources()?;
    Ok(())
}

#[test]
fn index_source_linux_identity_reopen() -> TestResult {
    let (temp, mut store) = temp_store()?;
    let packet = frames::tcp(false, 100, 2, b"")?;
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 7)?;
    let time = l2_capture::CaptureTimestamp::new(
        12,
        l2_capture::TimestampResolution::MICROSECOND,
        0,
        l2_capture::TimestampSource::Unknown,
    );
    let meta = packet.metadata();
    let packet = CapturedFrame::new(
        packet.bytes().to_vec(),
        l2_capture::CaptureMetadata::new(
            meta.interface(),
            meta.original_len(),
            None,
            Some(time),
            meta.direction(),
            meta.vlan(),
            meta.fcs(),
        )
        .with_link_type(meta.link_type())
        .with_linux_interface(identity),
    )?;
    let source = store.ingest("live.pcapng", Cursor::new(pcapng_single(&packet, None)?))?;
    drop(store);

    let store = Store::open(temp.path(), Options::default())?;
    assert_eq!(
        store
            .frame(&source.source_id, 1)?
            .metadata()
            .linux_interface(),
        Some(identity)
    );
    store.verify_sources()?;
    Ok(())
}

#[test]
fn bidirectional_flow_and_source_isolation() -> TestResult {
    let (_temp, mut store) = temp_store()?;
    let mut packets = vec![frames::tcp(false, 100, 2, b"")?];
    for number in 0..1400_u32 {
        packets.push(frames::tcp_ports(
            false,
            (41_000, 8000),
            number,
            0x10,
            b"noise",
        )?);
    }
    packets.push(frames::tcp(true, 900, 0x12, b"reply")?);
    let source = ingest_frames(&mut store, "distant.pcap", &packets)?;
    let first = store.packet(&source.source_id, 1)?;
    let last = store.packet(&source.source_id, 1402)?;
    assert!(first.flow.is_some());
    assert_eq!(first.flow, last.flow);
    assert_eq!(store.inventory()?.flows, 2);
    let mut selected = Vec::new();
    store.visit_flow_packets(first.flow.ok_or("missing flow")?, |p| {
        selected.push(p.number);
        Ok(())
    })?;
    assert_eq!(selected, [1, 1402]);

    // Different sources never share transport identity
    let (_t2, mut s2) = temp_store()?;
    let a = ingest_frames(&mut s2, "first", &[frames::tcp(false, 1, 2, b"a")?])?;
    let b = ingest_frames(&mut s2, "second", &[frames::tcp(false, 2, 2, b"b")?])?;
    assert_ne!(
        s2.packet(&a.source_id, 1)?.flow,
        s2.packet(&b.source_id, 1)?.flow
    );
    assert_eq!(s2.inventory()?.sources, 2);
    Ok(())
}

#[test]
fn ingest_rollback_duplicates_and_create_guard() -> TestResult {
    let (temp, mut store) = temp_store()?;
    assert!(Store::create(temp.path(), Options::default()).is_err());

    let good = capture(&[frames::tcp(false, 1, 2, b"abc")?])?;
    let mut truncated = good.clone();
    truncated.pop();
    assert!(store.ingest("truncated", Cursor::new(truncated)).is_err());
    assert_eq!(
        (store.inventory()?.sources, store.inventory()?.packets),
        (0, 0)
    );
    assert_eq!(std::fs::read_dir(temp.path().join("sources"))?.count(), 0);

    store.ingest("first", Cursor::new(&good))?;
    let err = store
        .ingest("same", Cursor::new(&good))
        .err()
        .ok_or("duplicate source content was accepted")?;
    assert!(err.to_string().contains("duplicate capture source content"));
    assert!(!err.to_string().contains("UNIQUE constraint"));
    assert_eq!(
        (store.inventory()?.sources, store.inventory()?.packets),
        (1, 1)
    );
    assert_eq!(std::fs::read_dir(temp.path().join("sources"))?.count(), 1);
    Ok(())
}

#[test]
fn persistent_ambiguous_and_vlan_scoped_dns_relationships() -> TestResult {
    let (_t1, mut s1) = temp_store()?;
    let mut distant = vec![udp(false, &dns(false))?];
    for number in 0..1400_u32 {
        distant.push(frames::tcp_ports(
            false,
            (42_000, 8000),
            number,
            0x10,
            b"noise",
        )?);
    }
    distant.push(udp(true, &dns(true))?);
    distant.push(frames::tcp(false, 100, 2, b"")?);
    ingest_frames(&mut s1, "distant-dns", &distant)?;
    let rels = collect_relationships(&s1, None)?;
    let rel = rels.first().ok_or("missing relationship")?;
    assert_eq!(
        (
            rel.request_packet,
            rel.response_packet,
            rel.destination_packet,
            rel.association.as_str()
        ),
        (Some(1), 1402, 1403, "unique")
    );
    assert_eq!(
        (rel.answer_range.packet, rel.answer_range.length),
        (Some(1402), 4)
    );

    let (_t2, mut s2) = temp_store()?;
    ingest_frames(
        &mut s2,
        "ambiguous-dns",
        &[
            udp(false, &dns(false))?,
            udp(false, &dns(false))?,
            udp(true, &dns(true))?,
            frames::tcp(false, 100, 2, b"")?,
        ],
    )?;
    let ambig = collect_relationships(&s2, None)?;
    let amb = ambig.first().ok_or("missing relationship")?;
    assert_eq!(
        (amb.request_packet, amb.association.as_str()),
        (None, "ambiguous")
    );

    let (_t3, mut s3) = temp_store()?;
    ingest_frames(
        &mut s3,
        "different-vlans",
        &[
            vlan(&udp(false, &dns(false))?, 7)?,
            vlan(&udp(true, &dns(true))?, 7)?,
            vlan(&frames::tcp(false, 100, 2, b"")?, 8)?,
        ],
    )?;
    assert!(collect_relationships(&s3, None)?.is_empty());
    Ok(())
}

#[test]
fn integrity_verification_rejects_file_and_index_tampering() -> TestResult {
    // Altered retained file bytes fail verify_sources, frame, and investigate_flow
    let (temp, mut store) = temp_store()?;
    let source = ingest_frames(
        &mut store,
        "source.pcap",
        &[frames::tcp(false, 100, 2, b"abc")?],
    )?;
    let packet = store.packet(&source.source_id, 1)?;
    let path = source_pcap_path(temp.path(), &source.source_id)?;
    let mut file = std::fs::OpenOptions::new().write(true).open(&path)?;
    file.seek(SeekFrom::Start(
        packet.range.offset + packet.range.length - 1,
    ))?;
    file.write_all(b"X")?;
    file.sync_all()?;
    assert!(store.frame(&source.source_id, 1).is_err());
    assert!(
        store
            .investigate_flow(packet.flow.ok_or("missing flow")?)
            .is_err()
    );
    std::fs::write(path, b"changed")?;
    assert!(store.verify_sources().is_err());

    // Tampered SQL index rows fail verify_sources
    for (packets, sql) in [
        (
            vec![frames::tcp(false, 1, 2, b"abc")?],
            "UPDATE packets SET offset=offset+1",
        ),
        (
            vec![udp(false, &dns(false))?, udp(true, &dns(true))?],
            "UPDATE dns_addresses SET address=X'c0000263'",
        ),
    ] {
        let (dir, mut s) = temp_store()?;
        ingest_frames(&mut s, "source", &packets)?;
        open_db(dir.path())?.execute(sql, [])?;
        assert!(s.verify_sources().is_err(), "accepted: {sql}");
    }
    Ok(())
}

#[test]
fn indexed_flow_source_packet_ranges() -> TestResult {
    let (_temp, mut store) = temp_store()?;
    let payload = b"POST /data HTTP/1.1\r\nContent-Length: 4\r\n\r\nABCD";
    let source = ingest_frames(
        &mut store,
        "http.pcap",
        &[
            frames::tcp(false, 100, 2, b"")?,
            frames::tcp_ports(false, (41_000, 8000), 500, 0x10, b"noise")?,
            frames::tcp(false, 101, 0x18, payload)?,
            frames::tcp(false, 101 + u32::try_from(payload.len())?, 0x11, b"")?,
        ],
    )?;
    let result = store.investigate_flow(flow_id(&store, &source.source_id, 1)?)?;
    let body = find_node(&result.case, "http_body")?;
    assert_eq!(body.ranges.first().and_then(|r| r.packet), Some(3));
    assert_eq!(
        body.ranges.first().map(|r| r.source.as_str()),
        Some(source.source_id.as_str())
    );
    let blob = result
        .case
        .blobs()
        .iter()
        .find(|b| Some(&b.id) == body.blob.as_ref())
        .ok_or("missing carved bytes")?;
    assert_eq!(blob.bytes, b"ABCD");
    assert!(result.complete);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn renamed_index_directory_redirected() -> TestResult {
    let temp = tempfile::tempdir()?;
    let original = temp.path().join("original");
    let moved = temp.path().join("moved");
    std::fs::create_dir(&original)?;
    let mut store = Store::create(&original, Options::default())?;
    let source = ingest_frames(
        &mut store,
        "held-source",
        &[frames::tcp(false, 1, 2, b"abc")?],
    )?;
    std::fs::rename(&original, &moved)?;
    std::fs::create_dir(&original)?;
    assert!(
        ingest_frames(
            &mut store,
            "later-source",
            &[frames::tcp(false, 2, 2, b"def")?]
        )
        .is_err()
    );
    assert!(store.frame(&source.source_id, 1).is_ok());
    store.verify_sources()?;
    assert_eq!(std::fs::read_dir(&original)?.count(), 0);
    assert_eq!(std::fs::read_dir(moved.join("sources"))?.count(), 1);
    Ok(())
}
