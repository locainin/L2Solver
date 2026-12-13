pub mod common;

use common::pcapng::{
    BE, LE, TestResult, block, concat, drain_summary, enhanced_packet, interface, shb_idb,
    statistics,
};
use l2_pcap::{Error, PcapNgReader};
use std::io::Cursor;

#[test]
fn packet_drop_presence_and_intervals() -> TestResult {
    for order in [LE, BE] {
        let mut capture = concat(&[
            shb_idb(order, 64, &[]),
            enhanced_packet(order, 0, 1, &[1], 1, &[]),
        ]);
        let mut reader = PcapNgReader::new(Cursor::new(capture.clone()))?;
        assert!(reader.next_packet()?.is_some());
        assert_eq!(
            reader.collection_summary().enhanced_packet_packets_dropped,
            None
        );

        let (zero, first, second) = (order.u64(0), order.u64(9), order.u64(4));
        capture.extend_from_slice(&enhanced_packet(order, 0, 2, &[2], 1, &[(4, &zero)]));
        let mut reader = PcapNgReader::new(Cursor::new(capture.clone()))?;
        assert!(reader.next_packet()?.is_some());
        assert!(reader.next_packet()?.is_some());
        assert_eq!(
            reader.collection_summary().enhanced_packet_packets_dropped,
            Some(0)
        );
        assert_eq!(
            reader.collection_summary().authority().as_str(),
            "source_declared"
        );

        capture.extend_from_slice(&enhanced_packet(order, 0, 3, &[3], 1, &[(4, &first)]));
        capture.extend_from_slice(&enhanced_packet(order, 0, 4, &[4], 1, &[(4, &second)]));
        assert_eq!(
            drain_summary(capture)?.enhanced_packet_packets_dropped,
            Some(13)
        );
    }
    Ok(())
}

#[test]
fn interface_statistics_section_maxima() -> TestResult {
    for order in [LE, BE] {
        let (one, three, four, five, seven) = (
            order.u64(1),
            order.u64(3),
            order.u64(4),
            order.u64(5),
            order.u64(7),
        );
        let capture = concat(&[
            shb_idb(order, 64, &[]),
            interface(order, 64, &[]),
            statistics(order, 0, &[(5, &five), (7, &three)]),
            statistics(order, 0, &[(5, &seven), (7, &one)]),
            statistics(order, 1, &[(5, &four)]),
            shb_idb(order, 64, &[]),
            statistics(order, 0, &[(5, &one), (7, &five)]),
        ]);
        let result = drain_summary(capture)?;
        assert_eq!(
            (
                result.interface_statistics_interface_dropped,
                result.interface_statistics_os_dropped
            ),
            (Some(12), Some(8))
        );
    }
    Ok(())
}

#[test]
fn interface_statistics_minimum_block() -> TestResult {
    for order in [LE, BE] {
        // The required fields fit in a 24-byte block when options are absent
        let stats = block(order, 5, &[0; 12]);
        assert_eq!(stats.len(), 24);
        let capture = concat(&[
            shb_idb(order, 64, &[]),
            stats,
            enhanced_packet(order, 0, 1, &[0x42], 1, &[]),
        ]);
        let mut reader = PcapNgReader::new(Cursor::new(capture))?;
        let packet = reader.next_packet();
        assert!(
            matches!(&packet, Ok(Some(_))),
            "minimum-length statistics block must not stop following packet"
        );
        assert_eq!(packet?.ok_or("missing packet")?.bytes(), [0x42]);
        assert!(reader.next_packet()?.is_none());
        let summary = reader.collection_summary();
        assert_eq!(
            (
                summary.interface_statistics_interface_dropped,
                summary.interface_statistics_os_dropped
            ),
            (None, None)
        );
    }
    Ok(())
}

#[test]
fn interface_statistics_invalid_fields() {
    for order in [LE, BE] {
        let header = shb_idb(order, 64, &[]);
        let count = order.u64(1);
        for record in [
            statistics(order, 0, &[(5, &[0; 4])]),
            statistics(order, 0, &[(7, &count), (7, &count)]),
            statistics(order, 1, &[(5, &count)]),
            block(order, 5, &[]),
        ] {
            assert!(drain_summary(concat(&[header.clone(), record])).is_err());
        }
    }
}

#[test]
fn drop_total_overflow_terminates_reader() -> TestResult {
    let epb_overflow = concat(&[
        shb_idb(LE, 64, &[]),
        enhanced_packet(LE, 0, 1, &[1], 1, &[(4, &LE.u64(u64::MAX))]),
        enhanced_packet(LE, 0, 2, &[2], 1, &[(4, &LE.u64(1))]),
    ]);
    let mut reader = PcapNgReader::new(Cursor::new(epb_overflow))?;
    assert!(reader.next_packet()?.is_some());
    assert!(reader.next_packet().is_err());
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));

    let isb_overflow = concat(&[
        shb_idb(BE, 64, &[]),
        interface(BE, 64, &[]),
        statistics(BE, 0, &[(5, &BE.u64(u64::MAX))]),
        statistics(BE, 1, &[(5, &BE.u64(1))]),
    ]);
    let mut reader = PcapNgReader::new(Cursor::new(isb_overflow))?;
    assert!(matches!(
        reader.next_packet(),
        Err(Error::LossCounterOverflow)
    ));
    assert_eq!(
        reader
            .collection_summary()
            .interface_statistics_interface_dropped,
        Some(u64::MAX)
    );
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    Ok(())
}
