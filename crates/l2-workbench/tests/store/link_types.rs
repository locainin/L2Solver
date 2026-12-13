use super::{TestResult, classic_with_link, frames, temp_store};
use l2_capture::{CaptureLocator, LinkType};
use l2_workbench::store::{Options, SharedFactKind, SharedOccurrenceCursor, Store};
use sha2::{Digest, Sha256};
use std::io::Cursor;

#[test]
fn opaque_classic_evidence_without_transport() -> TestResult {
    let raw = frames::tcp(false, 41, 0x18, b"opaque")?;
    let raw_len = u64::try_from(raw.bytes().len())?;
    let raw_digest: [u8; 32] = Sha256::digest(raw.bytes()).into();

    for link_type in [12_u16, 228, 0x1234] {
        let (tmp, mut writer) = temp_store()?;
        let first = writer.ingest(
            "opaque-first",
            Cursor::new(classic_with_link(link_type, 1, std::slice::from_ref(&raw))?),
        )?;
        let second = writer.ingest(
            "opaque-second",
            Cursor::new(classic_with_link(link_type, 2, std::slice::from_ref(&raw))?),
        )?;
        assert_ne!(first.source_id, second.source_id);
        for r in [&first, &second] {
            assert_eq!(
                (
                    r.packets,
                    r.transport_packets,
                    r.unsupported_transport_packets
                ),
                (1, 0, 1)
            );
        }
        assert_eq!(
            (
                writer.inventory()?.flows,
                writer.inventory()?.unsupported_transport_packets
            ),
            (0, 2)
        );
        drop(writer);

        let store = Store::open(tmp.path(), Options::default())?;
        store.verify_sources()?;
        for r in [&first, &second] {
            let p = store.packet(&r.source_id, 1)?;
            assert_eq!(
                (p.flow, p.range.offset, p.range.length),
                (None, 40, raw_len)
            );
            let f = store.frame(&r.source_id, 1)?;
            assert_eq!(f.bytes(), raw.bytes());
            assert_eq!(f.metadata().link_type(), LinkType::Unknown(link_type));
            assert!(!f.metadata().link_type().is_supported());
            assert_eq!(
                f.metadata().locator(),
                Some(CaptureLocator::ClassicPcap {
                    record_offset: 24,
                    data_offset: 40
                })
            );
        }
        assert_shared_packet_evidence(&store, raw_digest, raw_len)?;
    }
    Ok(())
}

fn assert_shared_packet_evidence(store: &Store, digest: [u8; 32], raw_len: u64) -> TestResult {
    let mut groups = Vec::new();
    store.visit_shared_groups(None, None, |g| {
        groups.push(g);
        Ok(())
    })?;
    assert_eq!(groups.len(), 1);
    let g = groups.first().ok_or("packet-byte group missing")?;
    assert_eq!(
        (g.kind, g.key.as_slice(), g.source_count, g.occurrence_count),
        (SharedFactKind::PacketBytes, digest.as_slice(), 2, 2)
    );

    let mut occs = Vec::new();
    store.visit_shared_occurrences(g.kind, &g.key, None, None, |o| {
        occs.push(o);
        Ok(())
    })?;
    assert_eq!(occs.len(), 2);
    assert!(
        occs.iter()
            .all(|o| o.packet == 1 && o.range.length == raw_len && o.scope.is_none())
    );
    assert_ne!(
        occs.first().map(|o| o.source_id.as_str()),
        occs.get(1).map(|o| o.source_id.as_str())
    );

    let first_occ = occs.first().ok_or("first witness missing")?;
    let cursor = SharedOccurrenceCursor {
        source_id: first_occ.source_id.clone(),
        packet: first_occ.packet,
    };
    let mut remaining = Vec::new();
    store.visit_shared_occurrences(g.kind, &g.key, Some(&cursor), None, |o| {
        remaining.push(o);
        Ok(())
    })?;
    assert_eq!(remaining.len(), 1);
    assert_ne!(
        remaining.first().map(|o| o.source_id.as_str()),
        Some(first_occ.source_id.as_str())
    );
    Ok(())
}
