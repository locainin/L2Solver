use crate::common::pcapng::{
    LE, TestResult, block, concat, enhanced_packet, option, section_header,
    section_header_with_options, shb_idb,
};
use l2_pcap::{Error, PcapNgReader};
use std::io::Cursor;

fn option_error(is_packet: bool, code: u16, value: &[u8], duplicate: bool) -> TestResult<Error> {
    let values = if duplicate {
        vec![(code, value), (code, value)]
    } else {
        vec![(code, value)]
    };
    let capture = if is_packet {
        concat(&[
            shb_idb(LE, 128, &[]),
            enhanced_packet(LE, 0, 0, &[0xaa], 1, &values),
        ])
    } else {
        shb_idb(LE, 64, &values)
    };
    match PcapNgReader::new(Cursor::new(capture))?.next_packet() {
        Err(error) => Ok(error),
        Ok(Some(_)) => Err("capture produced a packet instead of an option error".into()),
        Ok(None) => Err("capture ended without an option error".into()),
    }
}

#[test]
fn enforces_option_count_limit() -> TestResult {
    for count in [127_usize, 128] {
        let values: Vec<(u16, &[u8])> = (0..count).map(|_| (99, [1].as_slice())).collect();
        let mut reader = PcapNgReader::new(Cursor::new(shb_idb(LE, 64, &values)))?;
        if count == 127 {
            assert!(reader.next_packet()?.is_none());
        } else {
            assert!(matches!(
                reader.next_packet(),
                Err(Error::OptionLimitExceeded { limit: 128 })
            ));
        }
    }
    Ok(())
}

#[test]
fn known_option_duplicates_rejected_scope() -> TestResult {
    let section = section_header_with_options(LE, -1, &[(2, &[1]), (2, &[1])]);
    assert!(matches!(
        PcapNgReader::new(Cursor::new(section)),
        Err(Error::DuplicateOption {
            block_type: 0x0a0d_0d0a,
            code: 2
        })
    ));

    for (code, value) in [
        (2, [1].as_slice()),
        (6, &[0; 6]),
        (7, &[0; 8]),
        (9, &[6]),
        (10, &[0; 4]),
        (11, &[1]),
    ] {
        assert!(matches!(
            option_error(false, code, value, true)?,
            Error::DuplicateOption { block_type: 1, code: actual } if actual == code
        ));
    }

    for (code, value) in [(2, [0; 4].as_slice()), (4, &[0; 8])] {
        assert!(matches!(
            option_error(true, code, value, true)?,
            Error::DuplicateOption { block_type: 6, code: actual } if actual == code
        ));
    }
    Ok(())
}

#[test]
fn checks_known_option_lengths() -> TestResult {
    let section = section_header_with_options(LE, -1, &[(2988, &[0; 3])]);
    assert!(matches!(
        PcapNgReader::new(Cursor::new(section)),
        Err(Error::InvalidOptionLength { code: 2988, .. })
    ));

    for (is_packet, code, value) in [
        (false, 4, [0; 7].as_slice()),
        (false, 5, &[0; 7]),
        (false, 6, &[0; 7]),
        (false, 7, &[0; 7]),
        (false, 9, &[]),
        (false, 10, &[0; 3]),
        (false, 11, &[]),
        (true, 2, &[0; 3]),
        (true, 3, &[]),
        (true, 4, &[0; 7]),
    ] {
        assert!(matches!(
            option_error(is_packet, code, value, false)?,
            Error::InvalidOptionLength { code: actual, .. } if actual == code
        ));
    }
    Ok(())
}

#[test]
fn rejects_truncated_options() -> TestResult {
    let after_term = shb_idb(LE, 64, &[(0, &[]), (99, &[1])]);
    assert!(matches!(
        PcapNgReader::new(Cursor::new(after_term))?.next_packet(),
        Err(Error::OptionAfterTerminator { block_type: 1 })
    ));

    // IDB fixed body (8 bytes) plus an option header (code 99, length 1) with no value bytes
    let mut body = Vec::new();
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&0_u16.to_le_bytes());
    body.extend_from_slice(&64_u32.to_le_bytes());
    body.extend_from_slice(&99_u16.to_le_bytes());
    body.extend_from_slice(&1_u16.to_le_bytes());
    let truncated = concat(&[section_header(LE, -1), block(LE, 1, &body)]);
    assert!(matches!(
        PcapNgReader::new(Cursor::new(truncated))?.next_packet(),
        Err(Error::UnexpectedEof {
            section: "PCAPNG option value",
            ..
        })
    ));
    Ok(())
}

#[test]
fn comment_options_known_repeatable() -> TestResult {
    let mut reader = PcapNgReader::new(Cursor::new(shb_idb(LE, 64, &[(1, b"a"), (1, b"bc")])))?;
    assert!(reader.next_packet()?.is_none());
    assert_eq!(
        reader
            .interface_descriptions()
            .first()
            .ok_or("missing interface")?
            .unknown_options(),
        []
    );
    Ok(())
}

#[test]
fn rejects_non_empty_options_missing_terminator() -> TestResult {
    // Non-empty SHB options without opt_endofopt
    let mut shb_body = Vec::new();
    shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    shb_body.extend_from_slice(&1_u16.to_le_bytes());
    shb_body.extend_from_slice(&0_u16.to_le_bytes());
    shb_body.extend_from_slice(&(-1_i64).to_le_bytes());
    shb_body.extend_from_slice(&option(LE, 1, b"note"));
    assert!(matches!(
        PcapNgReader::new(Cursor::new(block(LE, 0x0a0d_0d0a, &shb_body))),
        Err(Error::MissingOptionTerminator {
            block_type: 0x0a0d_0d0a
        })
    ));

    // Non-empty IDB options without opt_endofopt
    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&1_u16.to_le_bytes());
    idb_body.extend_from_slice(&0_u16.to_le_bytes());
    idb_body.extend_from_slice(&64_u32.to_le_bytes());
    idb_body.extend_from_slice(&option(LE, 9, &[6]));
    let idb_capture = concat(&[section_header(LE, -1), block(LE, 1, &idb_body)]);
    assert!(matches!(
        PcapNgReader::new(Cursor::new(idb_capture))?.next_packet(),
        Err(Error::MissingOptionTerminator { block_type: 1 })
    ));

    // Non-empty EPB options without opt_endofopt
    let mut epb_body = Vec::new();
    epb_body.extend_from_slice(&0_u32.to_le_bytes());
    epb_body.extend_from_slice(&0_u32.to_le_bytes());
    epb_body.extend_from_slice(&1_u32.to_le_bytes());
    epb_body.extend_from_slice(&1_u32.to_le_bytes());
    epb_body.extend_from_slice(&1_u32.to_le_bytes());
    epb_body.extend_from_slice(&[0xaa, 0, 0, 0]);
    epb_body.extend_from_slice(&option(LE, 2, &1_u32.to_le_bytes()));
    let epb_capture = concat(&[shb_idb(LE, 64, &[]), block(LE, 6, &epb_body)]);
    assert!(matches!(
        PcapNgReader::new(Cursor::new(epb_capture))?.next_packet(),
        Err(Error::MissingOptionTerminator { block_type: 6 })
    ));
    Ok(())
}
