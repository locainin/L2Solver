use super::{
    TestResult, capture, classic_with_link, collect_flows, cooked_fixture, dns, fragments, frames,
    open_db, temp_store, udp,
};
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, InterfaceId, LinkType,
    TimestampResolution, TimestampSource,
};
use l2_pcap::{InterfaceConfig, PcapNgWriter};
use l2_workbench::store::{Options, SharedFactKind, Store};
use std::{error::Error, io::Cursor};

fn ipv6_from_ipv4(frame: &CapturedFrame, protocol: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let body = frame.bytes().get(34..).ok_or("missing IPv4 body")?;
    let mut bytes = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0,
    ];
    bytes.extend_from_slice(&u16::try_from(body.len())?.to_be_bytes());
    bytes.extend_from_slice(&[protocol, 64]);
    bytes.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    bytes.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    bytes.extend_from_slice(body);
    Ok(bytes)
}

fn cooked_frame(bytes: &[u8], version: u16, ifindex: u32) -> Result<CapturedFrame, Box<dyn Error>> {
    cooked_fixture::cooked(
        bytes,
        version,
        InterfaceId {
            section: 0,
            index: 0,
        },
        ifindex,
    )
}

#[test]
fn classic_cooked_indexes_ipv4_ipv6_tcp_udp_and_shared_nontransport_facts() -> TestResult {
    let tcp4 = frames::tcp(false, 101, 0x18, b"data")?;
    let udp4 = udp(false, &dns(false))?;
    let tcp6 = ipv6_from_ipv4(&tcp4, 6)?;
    let udp6 = ipv6_from_ipv4(&udp4, 17)?;
    let fragment = fragments::fragment(0x2000, b"fragment")?;

    for version in [113_u16, 276] {
        let pkts = [
            cooked_frame(tcp4.bytes(), version, 37)?,
            cooked_frame(udp4.bytes(), version, 37)?,
            cooked_frame(&tcp6, version, 37)?,
            cooked_frame(&udp6, version, 37)?,
            cooked_frame(fragment.bytes(), version, 37)?,
        ];
        let (tmp, mut store) = temp_store()?;
        let first = store.ingest("first", Cursor::new(classic_with_link(version, 1, &pkts)?))?;
        let second = store.ingest("second", Cursor::new(classic_with_link(version, 2, &pkts)?))?;
        assert_eq!(
            (first.transport_packets, first.unsupported_transport_packets),
            (4, 1)
        );
        assert_eq!(store.inventory()?.flows, 8);
        assert!(store.packet(&first.source_id, 1)?.flow.is_some());
        assert!(store.packet(&first.source_id, 5)?.flow.is_none());

        let mut found_fragment = false;
        store.visit_shared_occurrences(
            SharedFactKind::IpAddress,
            &[192, 0, 2, 1],
            None,
            None,
            |o| {
                if o.source_id == first.source_id && o.packet == 5 {
                    found_fragment = o.scope.is_some();
                }
                Ok(())
            },
        )?;
        assert!(
            found_fragment,
            "fragment IP address and scope must be indexed"
        );

        let mut question_offset = None;
        store.visit_shared_groups(None, None, |group| {
            if group.kind == SharedFactKind::DnsQuestion {
                store.visit_shared_occurrences(group.kind, &group.key, None, None, |o| {
                    if o.source_id == first.source_id && o.packet == 2 {
                        question_offset = Some(o.range.offset);
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        let link_header = if version == 113 { 16 } else { 20 };
        assert_eq!(
            question_offset,
            Some(store.packet(&first.source_id, 2)?.range.offset + link_header + 28)
        );
        assert_eq!(
            store.frame(&second.source_id, 1)?.bytes(),
            pkts.first().ok_or("missing cooked frame")?.bytes()
        );
        store.verify_sources()?;
        drop(store);
        Store::open(tmp.path(), Options::default())?.verify_sources()?;
    }
    Ok(())
}

#[test]
fn pcapng_sll2_ifindex_is_separate_from_capture_interface_and_flow_scope() -> TestResult {
    let input = frames::tcp(false, 101, 0x18, b"data")?;
    let mut writer = PcapNgWriter::new(Vec::new(), 1_048_576)?;
    let iface = InterfaceId {
        section: 0,
        index: 0,
    };
    writer.add_interface(
        iface,
        InterfaceConfig::new_with_link_type(
            LinkType::LinuxSll2,
            65_535,
            TimestampResolution::MICROSECOND,
            0,
            FcsStatus::Unknown,
        )?,
    )?;
    for ifindex in [37_u32, 38, 37] {
        let bytes = cooked_frame(input.bytes(), 276, ifindex)?.bytes().to_vec();
        let meta = CaptureMetadata::new(
            iface,
            u32::try_from(bytes.len())?,
            None,
            Some(CaptureTimestamp::new(
                1,
                TimestampResolution::MICROSECOND,
                0,
                TimestampSource::CaptureFile,
            )),
            Direction::Unknown,
            None,
            FcsStatus::Unknown,
        )
        .with_link_type(LinkType::LinuxSll2);
        writer.write_frame(&CapturedFrame::new(bytes, meta)?)?;
    }
    writer.finish()?;

    let (_tmp, mut store) = temp_store()?;
    let receipt = store.ingest("sll2", Cursor::new(writer.into_inner()))?;
    assert_eq!(receipt.transport_packets, 3);
    let first = store.packet(&receipt.source_id, 1)?.flow;
    assert_eq!(first, store.packet(&receipt.source_id, 3)?.flow);
    assert_ne!(first, store.packet(&receipt.source_id, 2)?.flow);
    let flows = collect_flows(&store)?;
    assert_eq!(flows.len(), 2);
    for (flow, ifindex) in flows.iter().zip([37, 38]) {
        assert_eq!(flow.scope.get("interface"), Some(&serde_json::json!(0)));
        assert_eq!(
            flow.scope.get("cooked_ifindex"),
            Some(&serde_json::json!(ifindex))
        );
        assert_eq!(flow.scope.get("vlan_ids"), Some(&serde_json::json!([])));
    }
    store.verify_sources()?;
    Ok(())
}

#[test]
fn legacy_index_and_unsupported_cooked_payloads() -> TestResult {
    let packet = frames::tcp(false, 101, 0x18, b"data")?;
    for version in [1_u16, 113, 276] {
        let bytes = if version == 1 {
            capture(std::slice::from_ref(&packet))?
        } else {
            classic_with_link(version, 1, &[cooked_frame(packet.bytes(), version, 37)?])?
        };
        let (tmp, mut store) = temp_store()?;
        store.ingest("old", Cursor::new(bytes))?;
        drop(store);
        open_db(tmp.path())?.pragma_update(None, "user_version", 5)?;
        let err = Store::open(tmp.path(), Options::default())
            .err()
            .ok_or("legacy index accepted")?;
        assert!(err.to_string().contains("rebuild"));
    }

    // Unsupported cooked payloads remain opaque without IP or flow facts
    let valid = cooked_frame(packet.bytes(), 276, 37)?;
    let mut bad_reserved = valid.bytes().to_vec();
    *bad_reserved.get_mut(3).ok_or("missing reserved field")? = 1;
    let mut vlan_proto = valid.bytes().to_vec();
    vlan_proto
        .get_mut(..2)
        .ok_or("missing protocol field")?
        .copy_from_slice(&0x8100_u16.to_be_bytes());
    let pkts = [
        CapturedFrame::new(bad_reserved, valid.metadata().clone())?,
        CapturedFrame::new(vlan_proto, valid.metadata().clone())?,
    ];
    let (_tmp, mut store) = temp_store()?;
    for second in [1, 2] {
        let r = store.ingest(
            "opaque",
            Cursor::new(classic_with_link(276, second, &pkts)?),
        )?;
        assert_eq!(
            (r.transport_packets, r.unsupported_transport_packets),
            (0, 2)
        );
    }
    assert_eq!(store.inventory()?.flows, 0);
    store.visit_shared_groups(None, None, |g| {
        assert_ne!(g.kind, SharedFactKind::IpAddress);
        Ok(())
    })?;
    store.verify_sources()?;
    Ok(())
}
