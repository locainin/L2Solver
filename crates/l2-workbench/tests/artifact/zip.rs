use l2_workbench::artifact::zip::{
    ZipArtifactError, ZipArtifactOmissionReason, ZipEntryDataFailure, has_zip_end_record,
    inspect_zip,
};
use std::error::Error;

use super::zip_support::{
    DescriptorFormat, FixtureEntry, add_optional_zip64_footer, append_central_record, build_zip,
    deflate, prepend_central_record, zip64_count_archive, zip64_data_descriptor_archive,
};

use crate::support::TestResult;
fn assert_invalid_archive(bytes: &[u8]) {
    assert!(matches!(
        inspect_zip(bytes),
        Err(ZipArtifactError::InvalidArchive)
    ));
}

fn patch_u16(bytes: &mut [u8], offset: usize, value: u16) -> TestResult {
    bytes
        .get_mut(offset..offset + 2)
        .ok_or("missing u16 field")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn digital_signature(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut record = b"PK\x05\x05".to_vec();
    record.extend_from_slice(&u16::try_from(payload.len())?.to_le_bytes());
    record.extend_from_slice(payload);
    Ok(record)
}

fn archive_extra_record(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut record = b"PK\x06\x08".to_vec();
    record.extend_from_slice(&u32::try_from(payload.len())?.to_le_bytes());
    record.extend_from_slice(payload);
    Ok(record)
}

#[test]
fn stored_deflated_and_unsafe_paths_retain_exact_bytes() -> TestResult {
    let plain = b"generic stored payload";
    let deflated = b"generic deflated payload";
    let archive = build_zip(&[
        FixtureEntry::stored(b"folder/stored.bin", plain),
        FixtureEntry::deflated(b"folder/deflated.bin", deflated, deflate(deflated)?),
    ])?;
    let report = inspect_zip(&archive)?;
    assert_eq!(
        (
            report.entry_count,
            report.entries.len(),
            report.extracted_entry_count,
            report.expanded_byte_count,
        ),
        (2, 2, 2, plain.len() + deflated.len())
    );
    let first = report.entries.first().ok_or("stored entry missing")?;
    assert_eq!(
        (
            first.metadata.raw_name.as_slice(),
            first.metadata.compressed_size,
            first.content.as_deref(),
            first.omission,
        ),
        (
            b"folder/stored.bin".as_slice(),
            u64::try_from(plain.len())?,
            Some(plain.as_slice()),
            None,
        )
    );
    let second = report.entries.get(1).ok_or("deflated entry missing")?;
    assert_eq!(
        (
            second.metadata.raw_name.as_slice(),
            second.content.as_deref(),
            second.omission
        ),
        (
            b"folder/deflated.bin".as_slice(),
            Some(deflated.as_slice()),
            None
        )
    );

    let traversal = build_zip(&[FixtureEntry::stored(b"../../outside.bin", b"payload")])?;
    let report = inspect_zip(&traversal)?;
    let entry = report.entries.first().ok_or("entry missing")?;
    assert_eq!(entry.metadata.raw_name, b"../../outside.bin");
    assert_eq!(entry.content.as_deref(), Some(b"payload".as_slice()));
    Ok(())
}

#[test]
fn zip64_footer_precedes_maximum_comment_window() -> TestResult {
    // The ZIP64 locator is outside the tail window and the stub shifts absolute offsets
    let mut bytes = vec![0; 109];
    bytes.extend_from_slice(&zip64_count_archive(0));
    let field = bytes.len().checked_sub(2).ok_or("no comment length")?;
    patch_u16(&mut bytes, field, u16::MAX)?;
    bytes.extend(std::iter::repeat_n(0, usize::from(u16::MAX)));
    assert!(has_zip_end_record(&bytes));
    bytes.push(0);
    assert!(!has_zip_end_record(&bytes));
    Ok(())
}

#[test]
fn competing_end_and_mismatched_counts_rejected() -> TestResult {
    let mut archive = build_zip(&[FixtureEntry::stored(b"visible.bin", b"member bytes")])?;
    let eocd = archive.len().checked_sub(22).ok_or("EOCD missing")?;
    patch_u16(&mut archive, eocd + 20, 22)?;
    // The legal comment is also an empty end record ending at EOF
    archive.extend_from_slice(b"PK\x05\x06");
    archive.extend_from_slice(&[0; 18]);
    assert!(has_zip_end_record(&archive));
    assert!(matches!(
        inspect_zip(&archive),
        Err(ZipArtifactError::AmbiguousEndRecords)
    ));

    let two = [
        FixtureEntry::stored(b"first.bin", b"first"),
        FixtureEntry::stored(b"second.bin", b"second"),
    ];
    for declared in [0_u16, 1] {
        let mut bad = build_zip(&two)?;
        let eocd = bad.len().checked_sub(22).ok_or("EOCD missing")?;
        // Both count fields agree while omitting real directory records
        patch_u16(&mut bad, eocd + 8, declared)?;
        patch_u16(&mut bad, eocd + 10, declared)?;
        assert_invalid_archive(&bad);
    }
    Ok(())
}

#[test]
fn central_directory_auxiliary_records_and_empty_zip64() -> TestResult {
    let entries = [FixtureEntry::stored(b"entry.bin", b"content")];
    let mut leading_extra = build_zip(&entries)?;
    prepend_central_record(&mut leading_extra, &archive_extra_record(b"extra")?)?;
    assert_eq!(inspect_zip(&leading_extra)?.extracted_entry_count, 1);

    let mut prefixed = leading_extra.clone();
    prefixed.splice(0..0, b"generic archive prefix".iter().copied());
    assert_eq!(inspect_zip(&prefixed)?.extracted_entry_count, 1);

    let mut with_zip64 = leading_extra;
    add_optional_zip64_footer(&mut with_zip64)?;
    assert_eq!(inspect_zip(&with_zip64)?.extracted_entry_count, 1);

    let mut empty_aux = build_zip(&[])?;
    prepend_central_record(&mut empty_aux, &archive_extra_record(&[])?)?;
    append_central_record(&mut empty_aux, &digital_signature(&[])?)?;
    assert_eq!(inspect_zip(&empty_aux)?.entry_count, 0);

    let mut one_sig = build_zip(&entries)?;
    append_central_record(&mut one_sig, &digital_signature(b"one")?)?;
    assert_eq!(inspect_zip(&one_sig)?.extracted_entry_count, 1);

    let mut repeated_sigs = build_zip(&entries)?;
    let sigs = [digital_signature(b"one")?, digital_signature(b"two")?].concat();
    append_central_record(&mut repeated_sigs, &sigs)?;
    assert_invalid_archive(&repeated_sigs);

    let mut early_sig = build_zip(&entries)?;
    prepend_central_record(&mut early_sig, &digital_signature(b"early")?)?;
    assert_invalid_archive(&early_sig);

    let mut late_extra = build_zip(&entries)?;
    append_central_record(&mut late_extra, &archive_extra_record(b"extra")?)?;
    assert_invalid_archive(&late_extra);

    let mut opt_empty = build_zip(&[])?;
    add_optional_zip64_footer(&mut opt_empty)?;
    assert_eq!(inspect_zip(&opt_empty)?.entry_count, 0);
    assert_eq!(inspect_zip(&zip64_count_archive(0))?.entry_count, 0);
    Ok(())
}

#[test]
fn valid_classic_and_zip64_data_descriptors_retained() -> TestResult {
    for (name, format) in [
        (b"signed.bin".as_slice(), DescriptorFormat::ClassicSigned),
        (
            b"unsigned.bin".as_slice(),
            DescriptorFormat::ClassicUnsigned,
        ),
    ] {
        let archive = build_zip(&[
            FixtureEntry::stored(name, b"descriptor bytes").with_data_descriptor(format)
        ])?;
        let report = inspect_zip(&archive)?;
        assert_eq!(
            (report.extracted_entry_count, report.omitted_entry_count),
            (1, 0)
        );
        assert_eq!(
            report.entries.first().and_then(|e| e.content.as_deref()),
            Some(b"descriptor bytes".as_slice())
        );
    }
    for signed in [true, false] {
        let archive = zip64_data_descriptor_archive(b"zip64.bin", b"zip64 bytes", signed)?;
        let report = inspect_zip(&archive)?;
        assert_eq!(
            (
                report.entry_count,
                report.extracted_entry_count,
                report.omitted_entry_count
            ),
            (1, 1, 0)
        );
        assert_eq!(
            report.entries.first().and_then(|e| e.content.as_deref()),
            Some(b"zip64 bytes".as_slice())
        );
    }
    Ok(())
}

#[test]
fn invalid_data_descriptors_and_encrypted_unknown_members_omitted() -> TestResult {
    let archive = build_zip(&[
        FixtureEntry::stored(b"wrong-crc.bin", b"first").with_data_descriptor_values(
            DescriptorFormat::ClassicSigned,
            1,
            5,
            5,
        ),
        FixtureEntry::deflated(b"wrong-size.bin", b"second", deflate(b"second")?)
            .with_data_descriptor_values(
                DescriptorFormat::ClassicSigned,
                crc32fast::hash(b"second"),
                8,
                7,
            ),
        FixtureEntry::stored(b"valid-later.bin", b"recovered")
            .with_data_descriptor(DescriptorFormat::ClassicSigned),
    ])?;
    let report = inspect_zip(&archive)?;
    assert_eq!(
        (
            report.extracted_entry_count,
            report.omitted_entry_count,
            report.expanded_byte_count
        ),
        (1, 2, b"recovered".len())
    );
    for idx in [0, 1] {
        let entry = report.entries.get(idx).ok_or("entry missing")?;
        assert_eq!(entry.content, None);
        assert_eq!(
            entry.omission,
            Some(ZipArtifactOmissionReason::EntryDataFailure {
                index: idx,
                failure: ZipEntryDataFailure::DataDescriptorMismatch,
            })
        );
    }
    assert_eq!(
        report.entries.get(2).and_then(|e| e.content.as_deref()),
        Some(b"recovered".as_slice())
    );
    Ok(())
}

#[test]
fn encrypted_and_unknown_compression_members_omitted() -> TestResult {
    let archive = build_zip(&[
        FixtureEntry::stored(b"encrypted.bin", b"encrypted payload").encrypted(),
        FixtureEntry::stored(b"opaque.bin", b"opaque payload").with_method(99),
    ])?;
    let report = inspect_zip(&archive)?;
    let enc = report.entries.first().ok_or("encrypted entry missing")?;
    assert!(enc.metadata.encrypted);
    assert_eq!(
        (enc.content.as_deref(), enc.omission),
        (None, Some(ZipArtifactOmissionReason::Encrypted))
    );
    let opq = report.entries.get(1).ok_or("opaque entry missing")?;
    assert_eq!(
        (opq.content.as_deref(), opq.omission),
        (
            None,
            Some(ZipArtifactOmissionReason::UnsupportedCompression { method: 99 })
        )
    );
    assert_eq!(
        (
            report.extracted_entry_count,
            report.omitted_entry_count,
            report.omissions.len()
        ),
        (0, 2, 2)
    );
    assert_eq!(
        report
            .omissions
            .iter()
            .map(|o| (o.reason, o.count))
            .collect::<Vec<_>>(),
        [
            (ZipArtifactOmissionReason::Encrypted, 1),
            (
                ZipArtifactOmissionReason::UnsupportedCompression { method: 99 },
                1
            ),
        ]
    );
    Ok(())
}

#[test]
fn corrupt_and_inconsistent_members_preserve_later_entries() -> TestResult {
    let archive = build_zip(&[
        FixtureEntry::stored(b"bad-crc.bin", b"payload").with_crc(0),
        FixtureEntry::deflated(b"bad-deflate.bin", b"expected output", vec![0xff]),
        FixtureEntry::stored(b"bad-size.bin", b"12345678").with_declared_sizes(8, 7),
        FixtureEntry::stored(b"good.bin", b"recovered payload"),
    ])?;
    let report = inspect_zip(&archive)?;
    assert_eq!(
        (
            report.entries.len(),
            report.extracted_entry_count,
            report.omitted_entry_count,
            report.expanded_byte_count,
            report.omissions.len(),
        ),
        (4, 1, 3, b"recovered payload".len(), 3)
    );
    let failures = ["crc_mismatch", "decompression_failure", "size_mismatch"];
    for (entry, failure) in report.entries.iter().zip(failures) {
        assert_eq!(entry.content, None);
        assert_eq!(
            serde_json::to_value(entry.omission)?,
            serde_json::json!({ "entry_data_failure": { "index": entry.metadata.index, "failure": failure } })
        );
    }
    let expected_omissions: Vec<_> = failures
        .iter()
        .enumerate()
        .map(|(i, f)| {
            serde_json::json!({ "reason": { "entry_data_failure": { "index": i, "failure": f } }, "count": 1 })
        })
        .collect();
    assert_eq!(
        report
            .omissions
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?,
        expected_omissions
    );
    let recovered = report.entries.get(3).ok_or("healthy entry missing")?;
    assert_eq!(
        (recovered.content.as_deref(), recovered.omission),
        (Some(b"recovered payload".as_slice()), None)
    );

    let mut inconsistent = build_zip(&[
        FixtureEntry::stored(b"first.dat", b"first bytes"),
        FixtureEntry::stored(b"second.dat", b"second bytes"),
    ])?;
    patch_u16(&mut inconsistent, 8, 8)?;
    let report = inspect_zip(&inconsistent)?;
    let first = report.entries.first().ok_or("first entry missing")?;
    assert_eq!(
        (first.content.as_deref(), first.omission),
        (
            None,
            Some(ZipArtifactOmissionReason::EntryDataFailure {
                index: 0,
                failure: ZipEntryDataFailure::InvalidEntryHeader,
            })
        )
    );
    let second = report.entries.get(1).ok_or("second entry missing")?;
    assert_eq!(
        (second.content.as_deref(), second.omission),
        (Some(b"second bytes".as_slice()), None)
    );
    assert_eq!(
        (report.extracted_entry_count, report.omitted_entry_count),
        (1, 1)
    );
    Ok(())
}

#[test]
fn truncated_archive_and_member_data_rejected() -> TestResult {
    let mut trunc_archive = build_zip(&[FixtureEntry::stored(b"truncated.bin", b"payload")])?;
    trunc_archive.truncate(trunc_archive.len().saturating_sub(8));
    assert_invalid_archive(&trunc_archive);

    let trunc_member = build_zip(&[
        FixtureEntry::stored(b"truncated-member.bin", b"payload").with_declared_sizes(8, 8)
    ])?;
    assert_invalid_archive(&trunc_member);
    Ok(())
}

#[test]
fn bzip2_and_lzma_members_verify_without_hiding_bad_neighbors() -> TestResult {
    // Bounded independently encoded streams from Python bz2 and zipfile
    let plain = b"a verified member";
    let bz = vec![
        66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 35, 231, 17, 199, 0, 0, 1, 17, 128, 64, 0, 55, 34,
        17, 0, 32, 0, 49, 0, 48, 32, 104, 211, 32, 180, 138, 190, 97, 146, 234, 43, 197, 220, 145,
        78, 20, 36, 8, 249, 196, 113, 192,
    ];
    let lz = vec![
        9, 4, 5, 0, 93, 0, 0, 128, 0, 0, 48, 136, 10, 198, 148, 83, 90, 167, 79, 124, 186, 218, 1,
        162, 169, 238, 66, 58, 143, 162, 2, 255, 255, 83, 96, 0, 0,
    ];
    let archive = build_zip(&[
        FixtureEntry::deflated(b"first", plain, bz.clone()).with_method(12),
        FixtureEntry::deflated(b"bad", plain, bz)
            .with_method(12)
            .with_crc(1),
        FixtureEntry::deflated(b"last", plain, lz)
            .with_method(14)
            .with_end_marker(),
    ])?;
    let report = inspect_zip(&archive)?;
    assert_eq!(report.extracted_entry_count, 2);
    assert_eq!(
        report.entries.first().and_then(|e| e.content.as_deref()),
        Some(plain.as_slice())
    );
    assert_eq!(
        report.entries.last().and_then(|e| e.content.as_deref()),
        Some(plain.as_slice())
    );
    assert!(matches!(
        report.entries.get(1).and_then(|e| e.omission),
        Some(ZipArtifactOmissionReason::EntryDataFailure {
            failure: ZipEntryDataFailure::CrcMismatch,
            ..
        })
    ));
    Ok(())
}

#[test]
fn duplicate_names_preserve_ordinals_and_validate_independently() -> TestResult {
    let archive = build_zip(&[
        FixtureEntry::stored(b"x", b"alpha"),
        FixtureEntry::deflated(b"x", b"beta", deflate(b"beta")?)
            .with_data_descriptor(DescriptorFormat::ClassicSigned),
        FixtureEntry::stored(b"x", b"gamma").with_crc(1),
        FixtureEntry::stored(b"x", b"alpha"),
    ])?;
    let prefixed = [b"prefix".as_slice(), &archive].concat();
    let report = inspect_zip(&prefixed)?;
    assert_eq!(report.prefix_bytes, Some(6));
    assert_eq!(report.entry_count, 4);
    for (ordinal, member) in report.entries.iter().enumerate() {
        assert_eq!(member.metadata.index, ordinal);
        assert_eq!(member.metadata.raw_name, b"x");
    }
    let [first, second, third, last] = report.entries.as_slice() else {
        return Err("missing member".into());
    };
    assert_eq!(first.content.as_deref(), Some(b"alpha".as_slice()));
    assert_eq!(second.content.as_deref(), Some(b"beta".as_slice()));
    assert!(matches!(
        third.omission,
        Some(ZipArtifactOmissionReason::EntryDataFailure {
            index: 2,
            failure: ZipEntryDataFailure::CrcMismatch
        })
    ));
    assert_eq!(last.content, first.content);
    Ok(())
}

#[test]
fn duplicate_names_cannot_hide_header_mismatches_or_aliases() -> TestResult {
    let mut archive = build_zip(&[
        FixtureEntry::stored(b"x", b"one"),
        FixtureEntry::stored(b"x", b"one"),
        FixtureEntry::stored(b"y", b"two"),
    ])?;
    *archive.get_mut(30).ok_or("missing name")? = b'z';
    let report = inspect_zip(&archive)?;
    assert_eq!(report.omitted_entry_count, 1);
    assert!(matches!(
        report.entries.first().and_then(|e| e.omission),
        Some(ZipArtifactOmissionReason::EntryDataFailure {
            index: 0,
            failure: ZipEntryDataFailure::InvalidEntryHeader
        })
    ));
    *archive.get_mut(30).ok_or("missing name")? = b'x';
    let earlier = archive
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .ok_or("directory")?;
    let offset = earlier + 47 + 42;
    archive
        .get_mut(offset..offset + 4)
        .ok_or("missing local header offset")?
        .fill(0);
    let report = inspect_zip(&archive)?;
    assert_eq!(report.omitted_entry_count, 2);
    assert_eq!(
        report.entries.last().and_then(|e| e.content.as_deref()),
        Some(b"two".as_slice())
    );
    Ok(())
}
