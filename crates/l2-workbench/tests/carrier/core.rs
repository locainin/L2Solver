use super::{TestResult, support::*};
use l2_workbench::{
    carrier::{
        Ambiguity,
        BitOrder::{LeastSignificantFirst as Lsb, MostSignificantFirst as Msb},
        CarrierError, CompositionEncoding as Enc, CompositionField as CField,
        CompositionPartStatus,
        FieldWidth::{Eight, One, Two},
        LengthArithmetic::{Add, Divide, Subtract},
        LengthMeaning,
        NumericByteOrder::{BigEndian as Be, LittleEndian as Le},
        OmissionReason,
        PartialBytePadding::{OneFill, Reject, ZeroFill},
        Rule, SourceReader, TimingStatus, Value, derive_composed, extract, search_composed,
        verify_sample_bytes,
    },
    derivation::{Constraint, DerivationStatus, HexCase, Operation, Recipe},
    hypothesis::CandidateStatus,
    measurement::Clock,
};
use std::io::{Cursor, Seek, SeekFrom, Write};

#[test]
fn extraction_exact_rules_packet_ranges_and_wide_numeric() -> TestResult {
    let bytes = [
        0x00, 0x01, 0x00, 0x02, b'A', b'a', 3, b'W', b'W', b'W', 3, b'c', b'o', b'm', 0,
    ];
    let mut source = verified_source(bytes.to_vec())?;
    let maps = [mapping(&source, 7, 0, u64::try_from(bytes.len())?)];
    let len_rule = Rule::LengthField {
        field: field(0, Two, Be),
        meaning: LengthMeaning::WholeMessage,
    };
    let ord_rule = Rule::OrderField {
        field: field(2, Two, Le),
    };
    let rules = [
        Rule::Bytes,
        Rule::Bits { order: Msb },
        Rule::MessageLength,
        Rule::Sequence,
        len_rule.clone(),
        ord_rule.clone(),
        Rule::DnsLabels {
            offset: 6,
            ascii_case_fold: false,
        },
        Rule::Capitalization,
    ];
    let report = extract_one(
        &mut source,
        sample(1, "event-1", 9, bytes.len(), &maps),
        &rules,
    )?;

    assert!(report.complete && report.observations.len() == 9);
    for (rule, val) in [
        (&Rule::MessageLength, 15),
        (&Rule::Sequence, 9),
        (&len_rule, 1),
        (&ord_rule, 512),
    ] {
        assert_unsigned(&report, rule, val);
    }
    let label = report
        .observations
        .iter()
        .find(|o| matches!(&o.value, Some(Value::DnsLabel { raw, .. }) if raw == b"WWW"))
        .ok_or("DNS label was not retained")?;
    let range = at(&label.ranges, 0)?;
    assert_eq!((range.packet, range.offset, range.length), (Some(7), 7, 3));
    assert!(report.observations.iter().any(|o| {
        o.rule == Rule::Capitalization
            && matches!(&o.value, Some(Value::Capitalization { pattern }) if pattern == &[1, 0, 1, 1, 1, 0, 0, 0])
    }));

    // Verify 64-bit unsigned order fields retain full u64::MAX without truncation
    let wide_rule = Rule::OrderField {
        field: field(0, Eight, Be),
    };
    let wide = extract_single(&[u8::MAX; 8], 6, 1, std::slice::from_ref(&wide_rule))?;
    assert_unsigned(&wide, &wide_rule, u64::MAX);
    Ok(())
}

#[test]
fn source_verification_range_errors_and_mutations() -> TestResult {
    let bytes = b"verified source".to_vec();
    let wrong_id = format!("sha256:{}", l2_workbench::sha256(b"different source"));
    let len = u64::try_from(bytes.len())?;
    assert!(SourceReader::verify(wrong_id, len, Cursor::new(bytes.clone())).is_err());

    // Incomplete mapping, out-of-bounds range, and conflicting overlaps must fail
    let mut source = verified_source(bytes)?;
    let short_map = [mapping(&source, 1, 0, 3)];
    assert!(
        extract_one(
            &mut source,
            sample(1, "e", 1, 4, &short_map),
            &[Rule::Bytes]
        )
        .is_err()
    );

    let mut bounded = verified_source(b"verified".to_vec())?;
    let oob_map = [mapping(&bounded, 32, 7, 2)];
    let oob = extract_one(&mut bounded, sample(1, "e", 1, 2, &oob_map), &[Rule::Bytes]);
    assert!(matches!(oob, Err(CarrierError::InvalidSourceRange)));

    let (left, right) = (
        verified_source(b"a".to_vec())?,
        verified_source(b"b".to_vec())?,
    );
    let overlaps = [mapping(&left, 1, 0, 1), mapping(&right, 1, 0, 1)];
    let conflict = extract(
        &mut [left, right],
        &[sample(2, "e", 1, 1, &overlaps)],
        &[Rule::Bytes],
    );
    assert!(conflict.is_err());

    // Both in-place byte overwrites and length changes invalidate verified sources
    for (packet, seek_pos) in [(29, SeekFrom::Start(0)), (30, SeekFrom::End(0))] {
        let original = b"verified range";
        let (mut file_source, mut writable) = verified_mutable_file_source(original)?;
        writable.seek(seek_pos)?;
        writable.write_all(b"X")?;
        writable.flush()?;
        let maps = [mapping(
            &file_source,
            packet,
            0,
            u64::try_from(original.len())?,
        )];
        let res = extract_one(
            &mut file_source,
            sample(1, "e", 1, original.len(), &maps),
            &[Rule::Bytes],
        );
        assert!(matches!(res, Err(CarrierError::SourceChanged)));
    }
    Ok(())
}

#[test]
fn sample_reconstruction_and_retained_byte_verification() -> TestResult {
    let first = verified_source(b"--ab".to_vec())?;
    let second = verified_source(b"CD++".to_vec())?;
    let combined = [
        byte_mapping(first.id(), 0, 3, 2, 2),
        byte_mapping(second.id(), 2, 9, 0, 2),
    ];
    let (m1, m2) = ([mapping(&first, 3, 2, 2)], [mapping(&second, 9, 0, 2)]);
    let mut sources = [first, second];

    let report = extract(
        &mut sources,
        &[sample(1, "e1", 1, 4, &combined)],
        &[Rule::Bytes],
    )?;
    let obs = at(&report.observations, 0)?;
    assert!(matches!(&obs.value, Some(Value::Bytes { bytes }) if bytes == b"abCD"));
    assert_eq!(obs.ranges.len(), 2);
    assert_eq!(
        (at(&obs.ranges, 0)?.packet, at(&obs.ranges, 1)?.packet),
        (Some(3), Some(9))
    );

    let samples = [sample(1, "e1", 1, 2, &m1), sample(2, "e2", 2, 2, &m2)];
    verify_sample_bytes(&mut sources, &samples, &[b"ab", b"CD"])?;
    for bad in [&[b"ab".as_slice(), b"XX".as_slice()][..], &[]] {
        assert!(matches!(
            verify_sample_bytes(&mut sources, &samples, bad),
            Err(CarrierError::SampleContentMismatch)
        ));
    }
    Ok(())
}

#[test]
fn source_reader_bounded_streaming_and_block_caching() -> TestResult {
    // Verify and identify both stream in fixed 64 KiB chunks even from non-zero cursor positions
    let verify_bytes = vec![0x5a; CHUNK_BYTES * 2 + 19];
    let (tracker, largest, read) = ReadTrackingCursor::new(verify_bytes.clone());
    let id = format!("sha256:{}", l2_workbench::sha256(&verify_bytes));
    let verified = SourceReader::verify(id, u64::try_from(verify_bytes.len())?, tracker)?;
    assert_eq!(verified.length(), u64::try_from(verify_bytes.len())?);
    assert_eq!(
        (largest.get(), read.get()),
        (CHUNK_BYTES, verify_bytes.len())
    );

    let id_bytes = vec![0xa5; CHUNK_BYTES * 2 + 31];
    let expected_id = format!("sha256:{}", l2_workbench::sha256(&id_bytes));
    let (mut tracker, largest, read) = ReadTrackingCursor::new(id_bytes.clone());
    tracker.seek(SeekFrom::Start(17))?;
    let identified = SourceReader::identify(tracker)?;
    assert_eq!(
        (identified.id(), identified.length()),
        (expected_id.as_str(), u64::try_from(id_bytes.len())?)
    );
    assert_eq!((largest.get(), read.get()), (CHUNK_BYTES, id_bytes.len()));

    // Repeated 1-byte ranges across multiple samples share one 64 KiB block read
    let block = pattern_bytes(CHUNK_BYTES)?;
    let source_id = format!("sha256:{}", l2_workbench::sha256(&block));
    let (tracker, largest, read) = ReadTrackingCursor::new(block.clone());
    let source = SourceReader::verify(source_id.clone(), u64::try_from(block.len())?, tracker)?;
    let maps = (0..32_usize)
        .map(|i| {
            Ok(byte_mapping(
                &source_id,
                i,
                u64::try_from(i + 1)?,
                u64::try_from(i)?,
                1,
            ))
        })
        .collect::<TestResult<Vec<_>>>()?;
    let samples = [
        sample(1, "first", 1, maps.len(), &maps),
        sample(2, "second", 2, maps.len(), &maps),
    ];
    let expected = block.get(..maps.len()).ok_or("fixture is too short")?;
    read.set(0);
    largest.set(0);
    verify_sample_bytes(&mut [source], &samples, &[expected, expected])?;
    assert_eq!((read.get(), largest.get()), (CHUNK_BYTES, CHUNK_BYTES));

    // Cross-block reads spanning into a final partial block reconstruct exact bytes
    let cross_bytes = pattern_bytes(CHUNK_BYTES * 2 + 19)?;
    let mut cross_src = verified_source(cross_bytes.clone())?;
    let (offset, length) = (CHUNK_BYTES * 2 - 3, 22);
    let cross_maps = [mapping(
        &cross_src,
        31,
        u64::try_from(offset)?,
        u64::try_from(length)?,
    )];
    let report = extract_one(
        &mut cross_src,
        sample(1, "cross", 1, length, &cross_maps),
        &[Rule::Bytes],
    )?;
    let slice = cross_bytes
        .get(offset..offset + length)
        .ok_or("fixture range out of bounds")?;
    assert!(
        matches!(at(&report.observations, 0)?.value.as_ref(), Some(Value::Bytes { bytes }) if bytes == slice)
    );
    Ok(())
}

#[test]
fn relationships_track_sources_events_and_ambiguity() -> TestResult {
    let first_src = verified_source(b"--shared--".to_vec())?;
    let second_src = verified_source(b"++shared++".to_vec())?;
    let (m1, m2) = (
        [mapping(&first_src, 3, 2, 6)],
        [mapping(&second_src, 8, 2, 6)],
    );
    let mut sources = [first_src, second_src];

    // Cross-source and cross-event with ambiguity retained
    let mut first = sample(1, "event-a", 1, 6, &m1);
    first.ambiguity = Ambiguity::MultipleCandidates;
    let both = extract(
        &mut sources,
        &[first, sample(2, "event-b", 1, 6, &m2)],
        &[Rule::Bytes, Rule::MessageLength],
    )?;
    let rel = both
        .relationships
        .iter()
        .find(|r| r.members.len() == 2)
        .ok_or("cross-source value relationship was not recorded")?;
    assert!(rel.cross_sources && rel.cross_events);
    assert_eq!(rel.ambiguity, Ambiguity::MultipleCandidates);
    assert_ne!(at(&rel.members, 0)?.ranges, at(&rel.members, 1)?.ranges);

    // Cross-source only (same event) and cross-event only (same source)
    let src_only = extract(
        &mut sources,
        &[sample(1, "same", 1, 6, &m1), sample(2, "same", 2, 6, &m2)],
        &[Rule::Bytes],
    )?;
    let rel = at(&src_only.relationships, 0)?;
    assert!(rel.cross_sources && !rel.cross_events);

    let first_only = sources.first_mut().ok_or("missing first source")?;
    let ev_only = extract(
        std::slice::from_mut(first_only),
        &[sample(1, "a", 1, 6, &m1), sample(2, "b", 2, 6, &m1)],
        &[Rule::Bytes],
    )?;
    let rel = at(&ev_only.relationships, 0)?;
    assert!(!rel.cross_sources && rel.cross_events);
    Ok(())
}

#[test]
fn timing_deltas_and_projection_composition() -> TestResult {
    let timing_part = || {
        part(
            vec![1, 2],
            Rule::Timing,
            None,
            CField::TimingDeltaTicks,
            unsigned_enc(One, Be),
        )
    };
    let shared = Clock::new("capture-a", "scope-a", 10, 6, 0)?;
    let measured = timing_report(shared.clone(), shared)?;
    let obs = at(&measured.observations, 0)?;
    assert!(matches!(
        obs.value.as_ref(),
        Some(Value::Timing {
            from_sequence: Some(1),
            to_sequence: Some(2),
            from_ticks: Some(10),
            to_ticks: Some(17),
            delta_ticks: Some(7),
            status: TimingStatus::Measured,
            left_clock: Some(left),
            right_clock: Some(right),
            ..
        }) if left.id == "capture-a" && right.id == "capture-a"
    ));
    let packets: Vec<_> = obs.ranges.iter().filter_map(|r| r.packet).collect();
    assert_eq!(
        (obs.sample_ids.as_slice(), packets.as_slice()),
        ([1, 2].as_slice(), [1, 2].as_slice())
    );

    let composed = compose_one(&measured, timing_part())?;
    assert!(composed.receipt().complete);
    assert_eq!(composed.bytes(), Some([7].as_slice()));
    assert_eq!(at(&composed.receipt().parts, 0)?.ranges.len(), 2);

    // Clock and scope mismatches stay unresolved and keep composed projections partial
    for (right_id, right_scope, expected) in [
        ("capture-b", "scope-a", TimingStatus::ClockMismatch),
        ("capture-a", "scope-b", TimingStatus::ScopeMismatch),
    ] {
        let report = timing_report(
            Clock::new("capture-a", "scope-a", 10, 6, 0)?,
            Clock::new(right_id, right_scope, 10, 6, 0)?,
        )?;
        assert!(report.observations.iter().any(|o| matches!(
            o.value.as_ref(),
            Some(Value::Timing { delta_ticks: None, status, .. }) if *status == expected
        )));
        let partial = compose_one(&report, timing_part())?;
        assert!(!partial.receipt().complete && partial.bytes().is_none());
    }
    Ok(())
}

#[test]
fn search_derivation_and_multi_source_byte_composition() -> TestResult {
    let report = extract_single(b"6869", 12, 1, &[Rule::Bytes])?;
    let composition = compose_one(&report, bytes_part(1))?;
    assert!(composition.receipt().complete);
    assert_eq!(composition.bytes(), Some(b"6869".as_slice()));
    assert_eq!(
        at(&at(&report.observations, 0)?.ranges, 0)?.packet,
        Some(12)
    );

    let constraints = vec![
        Constraint::Length { bytes: 2 },
        Constraint::Prefix {
            bytes: b"hi".to_vec(),
        },
        Constraint::Sha256 {
            expected_hex: l2_workbench::sha256(b"hi"),
        },
    ];
    let searched = search_composed(&composition, &hex_plan(constraints, 32))?;
    let candidate = searched
        .search
        .candidates
        .iter()
        .find(|c| c.status == CandidateStatus::ConstraintsSatisfied)
        .ok_or("explicit decode hypothesis did not satisfy all constraints")?;
    assert_eq!(candidate.recipe.steps, [Operation::HexDecode {}]);
    assert_eq!(candidate.constraints.len(), 3);
    let derived = derive_composed(&composition, &candidate.recipe)?;
    assert_eq!(derived.derivation.status, DerivationStatus::Completed);
    assert_eq!(derived.derivation.output, b"hi");
    assert_eq!(derived.recipe, candidate.recipe);

    // Multi-source byte composition preserves each event's packet range
    let (s1, s2) = (
        verified_source(b"--68".to_vec())?,
        verified_source(b"69++".to_vec())?,
    );
    let (m1, m2) = ([mapping(&s1, 61, 2, 2)], [mapping(&s2, 62, 0, 2)]);
    let multi = extract(
        &mut [s1, s2],
        &[sample(8, "e1", 1, 2, &m1), sample(9, "e2", 1, 2, &m2)],
        &[Rule::Bytes],
    )?;
    let composed = compose_parts(&multi, vec![bytes_part(8), bytes_part(9)])?;
    assert_eq!(composed.bytes(), Some(b"6869".as_slice()));
    assert_eq!(run_step(&composed, Operation::HexDecode {})?, b"hi");
    let packets: Vec<_> = composed
        .receipt()
        .parts
        .iter()
        .filter_map(|p| p.ranges.first().and_then(|r| r.packet))
        .collect();
    assert_eq!(packets, [61, 62]);
    Ok(())
}

#[test]
fn capitalization_bits_padded_bytes_provenance() -> TestResult {
    let report = extract_single(b"AbC", 21, 4, &[Rule::Capitalization])?;
    let cap_part = |order, padding| {
        part(
            vec![4],
            Rule::Capitalization,
            None,
            CField::Capitalization,
            Enc::Bits { order, padding },
        )
    };
    let msb = compose_one(&report, cap_part(Msb, ZeroFill))?;
    assert!(msb.receipt().complete);
    assert_eq!(msb.bytes(), Some([0xa0].as_slice()));
    let receipt_part = at(&msb.receipt().parts, 0)?;
    assert_eq!(receipt_part.logical_bit_length, Some(3));
    assert_eq!(at(&receipt_part.ranges, 0)?.packet, Some(21));
    assert_eq!(
        run_step(
            &msb,
            Operation::HexEncode {
                case: HexCase::Lower
            }
        )?,
        b"a0"
    );

    let lsb = compose_one(&report, cap_part(Lsb, OneFill))?;
    assert_eq!(lsb.bytes(), Some([0xfd].as_slice()));
    assert!(matches!(
        compose_one(&report, cap_part(Msb, Reject)),
        Err(CarrierError::InvalidCompositionEncoding)
    ));
    Ok(())
}

#[test]
fn incomplete_and_ambiguous_composition_blocks_derivation() -> TestResult {
    let mut source = verified_source(b"6869".to_vec())?;
    let maps = [mapping(&source, 31, 0, 4)];
    let mut omitted = sample(1, "event-incomplete", 1, 4, &maps);
    omitted.sequence = None;
    let omitted_report = extract_one(&mut source, omitted, &[Rule::Bytes, Rule::Sequence])?;
    let seq_part = part(
        vec![1],
        Rule::Sequence,
        None,
        CField::Unsigned,
        unsigned_enc(One, Be),
    );
    let partial = compose_parts(&omitted_report, vec![bytes_part(1), seq_part])?;
    assert!(!partial.receipt().complete && partial.bytes().is_none());
    assert!(matches!(
        derive_composed(&partial, &Recipe::default()),
        Err(CarrierError::IncompleteComposition)
    ));
    assert!(matches!(
        search_composed(&partial, &hex_plan(Vec::new(), 8)),
        Err(CarrierError::IncompleteComposition)
    ));

    // Ambiguous provenance blocks byte composition while preserving receipt provenance
    let ambig_maps = [mapping(&source, 32, 0, 4)];
    let mut ambiguous = sample(2, "event-ambiguous", 1, 4, &ambig_maps);
    ambiguous.ambiguity = Ambiguity::MultipleCandidates;
    let ambig_report = extract_one(&mut source, ambiguous, &[Rule::Bytes])?;
    let blocked = compose_one(&ambig_report, bytes_part(2))?;
    assert!(!blocked.receipt().complete && blocked.bytes().is_none());
    let receipt_part = at(&blocked.receipt().parts, 0)?;
    assert_eq!(receipt_part.ambiguity, Some(Ambiguity::MultipleCandidates));
    assert_eq!(receipt_part.status, CompositionPartStatus::Ambiguous);
    assert_eq!(at(&receipt_part.ranges, 0)?.packet, Some(32));
    Ok(())
}

#[test]
fn length_arithmetic_and_numeric_carrier_composition() -> TestResult {
    let report = extract_single(b"abcdefgh", 70, 1, &[Rule::MessageLength, Rule::Sequence])?;
    let len_part = |enc| part(vec![1], Rule::MessageLength, None, CField::Unsigned, enc);
    let adjusted = compose_one(&report, len_part(adjusted_len(Subtract, 2)))?;
    assert_eq!(adjusted.bytes(), Some([6].as_slice()));
    assert_eq!(
        at(&at(&adjusted.receipt().parts, 0)?.ranges, 0)?.packet,
        Some(70)
    );

    for bad in [
        adjusted_len(Subtract, 9),
        adjusted_len(Add, u64::MAX),
        adjusted_len(Divide, 0),
    ] {
        assert!(compose_one(&report, len_part(bad)).is_err());
    }
    let wrong_rule = part(
        vec![1],
        Rule::Sequence,
        None,
        CField::Unsigned,
        adjusted_len(Add, 1),
    );
    assert!(matches!(
        compose_one(&report, wrong_rule),
        Err(CarrierError::InvalidCompositionEncoding)
    ));

    // Order fields error on overflow instead of truncating and honor requested output byte order
    let ord_rule = Rule::OrderField {
        field: field(0, Two, Be),
    };
    let overflow = extract_single(&[1, 0], 43, 3, std::slice::from_ref(&ord_rule))?;
    let narrow = part(
        vec![3],
        ord_rule.clone(),
        None,
        CField::Unsigned,
        unsigned_enc(One, Be),
    );
    assert!(matches!(
        compose_one(&overflow, narrow),
        Err(CarrierError::CompositionOverflow)
    ));

    let reorder = extract_single(&[1, 2], 52, 5, std::slice::from_ref(&ord_rule))?;
    let little_endian_part = part(
        vec![5],
        ord_rule,
        None,
        CField::Unsigned,
        unsigned_enc(Two, Le),
    );
    let reordered = compose_one(&reorder, little_endian_part)?;
    assert_eq!(
        (reordered.bytes(), reordered.receipt().output_length),
        (Some([2, 1].as_slice()), Some(2))
    );
    Ok(())
}

#[test]
fn dns_label_composition_and_compressed_omission() -> TestResult {
    let mut source = verified_source(vec![4, b'6', b'8', b'6', b'9', 0, 3, b'W', b'W', b'W', 0])?;
    let (m1, m2) = ([mapping(&source, 54, 0, 6)], [mapping(&source, 55, 6, 5)]);
    let rule = Rule::DnsLabels {
        offset: 0,
        ascii_case_fold: true,
    };
    let report = extract(
        std::slice::from_mut(&mut source),
        &[sample(6, "dns-1", 1, 6, &m1), sample(7, "dns-2", 1, 5, &m2)],
        std::slice::from_ref(&rule),
    )?;
    let raw = compose_one(
        &report,
        part(vec![6], rule.clone(), Some(0), CField::DnsRaw, Enc::Bytes),
    )?;
    assert_eq!(raw.bytes(), Some(b"6869".as_slice()));
    assert_eq!(run_step(&raw, Operation::HexDecode {})?, b"hi");

    let folded = compose_one(
        &report,
        part(
            vec![7],
            rule.clone(),
            Some(0),
            CField::DnsComparison,
            Enc::Bytes,
        ),
    )?;
    assert_eq!(folded.bytes(), Some(b"www".as_slice()));
    assert_eq!(at(&at(&folded.receipt().parts, 0)?.ranges, 0)?.offset, 7);

    let compressed = extract_single(&[0xc0, 0x0c, 0x00], 4, 1, &[rule])?;
    assert!(!compressed.complete);
    assert!(
        compressed
            .omissions
            .iter()
            .any(|o| o.reason == OmissionReason::CompressedDnsName)
    );
    Ok(())
}
