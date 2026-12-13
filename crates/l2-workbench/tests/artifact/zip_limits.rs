use l2_workbench::artifact::zip::{
    MAX_ZIP_DEPTH, MAX_ZIP_ENTRIES, ZipArtifactError, ZipArtifactLimits, ZipArtifactOmissionReason,
    ZipArtifactReport, ZipEntryDataFailure, inspect_zip_at_depth,
    inspect_zip_at_depth_with_operation_budget, inspect_zip_with_limits,
};
use std::error::Error;

use super::zip_support::{FixtureEntry, build_zip, deflate, zip64_count_archive};

type TestResult = Result<(), Box<dyn Error>>;

fn has_omission(
    report: &ZipArtifactReport,
    reason: ZipArtifactOmissionReason,
    count: usize,
) -> bool {
    report
        .omissions
        .iter()
        .any(|o| o.reason == reason && o.count == count)
}

#[test]
fn entry_and_cumulative_expansion_limits_omit_excess_entries() -> TestResult {
    let def = ZipArtifactLimits::default();

    let single = build_zip(&[FixtureEntry::stored(b"large.bin", b"12345")])?;
    let report = inspect_zip_with_limits(
        &single,
        ZipArtifactLimits {
            max_entry_expanded_bytes: 4,
            ..def
        },
    )?;
    let entry = report.entries.first().ok_or("entry missing")?;
    assert_eq!(
        (
            entry.metadata.raw_name.as_slice(),
            entry.content.as_deref(),
            entry.omission,
            report.expanded_byte_count,
            report.omitted_entry_count,
        ),
        (
            b"large.bin".as_slice(),
            None,
            Some(ZipArtifactOmissionReason::EntryExpandedByteLimit),
            0,
            1,
        )
    );

    let two = build_zip(&[
        FixtureEntry::stored(b"first.bin", b"123"),
        FixtureEntry::stored(b"second.bin", b"456"),
    ])?;
    let report = inspect_zip_with_limits(
        &two,
        ZipArtifactLimits {
            max_total_expanded_bytes: 5,
            ..def
        },
    )?;
    assert_eq!(
        report.entries.first().and_then(|e| e.content.as_deref()),
        Some(b"123".as_slice())
    );
    let second = report.entries.get(1).ok_or("second entry missing")?;
    assert_eq!(
        (
            second.content.as_deref(),
            second.omission,
            report.expanded_byte_count,
            report.omitted_entry_count
        ),
        (
            None,
            Some(ZipArtifactOmissionReason::TotalExpandedByteLimit),
            3,
            1
        )
    );
    Ok(())
}

#[test]
fn zero_total_expansion_limit_allows_only_empty_entries() -> TestResult {
    let def = ZipArtifactLimits::default();
    let zero_pair = build_zip(&[
        FixtureEntry::stored(b"empty.bin", b""),
        FixtureEntry::stored(b"payload.bin", b"x"),
    ])?;
    let report = inspect_zip_with_limits(
        &zero_pair,
        ZipArtifactLimits {
            max_total_expanded_bytes: 0,
            ..def
        },
    )?;
    assert_eq!(
        (
            report.extracted_entry_count,
            report.expanded_byte_count,
            report.omitted_entry_count
        ),
        (1, 0, 1)
    );
    assert_eq!(
        report.entries.first().and_then(|e| e.content.as_deref()),
        Some(b"".as_slice())
    );
    let payload = report.entries.get(1).ok_or("payload entry missing")?;
    assert_eq!(
        (payload.content.as_deref(), payload.omission),
        (
            None,
            Some(ZipArtifactOmissionReason::TotalExpandedByteLimit)
        )
    );
    Ok(())
}

#[test]
fn failed_crc_consumes_archive_and_shared_operation_budgets() -> TestResult {
    let corrupt_bytes = b"123";
    let limits = ZipArtifactLimits {
        max_total_expanded_bytes: 5,
        ..ZipArtifactLimits::default()
    };
    let archive = build_zip(&[
        FixtureEntry::deflated(b"corrupt.bin", corrupt_bytes, deflate(corrupt_bytes)?).with_crc(0),
        FixtureEntry::stored(b"later.bin", b"456"),
    ])?;
    let report = inspect_zip_with_limits(&archive, limits)?;
    assert_eq!(
        report.entries.first().and_then(|e| e.omission),
        Some(ZipArtifactOmissionReason::EntryDataFailure {
            index: 0,
            failure: ZipEntryDataFailure::CrcMismatch,
        })
    );
    let later = report.entries.get(1).ok_or("later entry missing")?;
    assert_eq!(
        (
            later.content.as_deref(),
            later.omission,
            report.expanded_byte_count,
            report.expanded_work_byte_count
        ),
        (
            None,
            Some(ZipArtifactOmissionReason::TotalExpandedByteLimit),
            0,
            corrupt_bytes.len()
        )
    );

    let corrupt_only = build_zip(&[FixtureEntry::deflated(
        b"corrupt.bin",
        corrupt_bytes,
        deflate(corrupt_bytes)?,
    )
    .with_crc(0)])?;
    let later_only = build_zip(&[FixtureEntry::stored(b"later.bin", b"456")])?;
    let mut remaining = 5;
    let failed =
        inspect_zip_at_depth_with_operation_budget(&corrupt_only, limits, 0, &mut remaining)?;
    assert_eq!(
        (
            failed.expanded_byte_count,
            failed.expanded_work_byte_count,
            remaining
        ),
        (0, corrupt_bytes.len(), 2)
    );
    let blocked =
        inspect_zip_at_depth_with_operation_budget(&later_only, limits, 1, &mut remaining)?;
    assert_eq!((remaining, blocked.expanded_work_byte_count), (2, 0));
    let entry = blocked.entries.first().ok_or("later member missing")?;
    assert_eq!(
        (entry.content.as_deref(), entry.omission),
        (
            None,
            Some(ZipArtifactOmissionReason::OperationExpandedByteLimit)
        )
    );
    Ok(())
}

#[test]
fn entry_count_archive_size_and_depth_limits_enforced() -> TestResult {
    let def = ZipArtifactLimits::default();
    let three = build_zip(&[
        FixtureEntry::stored(b"one.bin", b"1"),
        FixtureEntry::stored(b"two.bin", b"2"),
        FixtureEntry::stored(b"three.bin", b"3"),
    ])?;
    let report = inspect_zip_with_limits(
        &three,
        ZipArtifactLimits {
            max_entries: 2,
            ..def
        },
    )?;
    assert_eq!(
        (
            report.entry_count,
            report.entries.len(),
            report.omitted_entry_count
        ),
        (3, 0, 3)
    );
    assert!(has_omission(
        &report,
        ZipArtifactOmissionReason::EntryCountLimit,
        3
    ));

    let count = MAX_ZIP_ENTRIES.saturating_add(1);
    let report = inspect_zip_with_limits(&zip64_count_archive(u64::try_from(count)?), def)?;
    assert_eq!(
        (
            report.entry_count,
            report.entries.len(),
            report.omitted_entry_count
        ),
        (count, 0, count)
    );
    assert!(has_omission(
        &report,
        ZipArtifactOmissionReason::EntryCountLimit,
        count
    ));

    let small = build_zip(&[FixtureEntry::stored(b"small.bin", b"x")])?;
    assert!(
        inspect_zip_with_limits(
            &small,
            ZipArtifactLimits {
                max_archive_bytes: small.len().saturating_sub(1),
                ..def
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn depth_limits_enforced_for_nested_and_zero_depth_archives() -> TestResult {
    let def = ZipArtifactLimits::default();
    let small = build_zip(&[FixtureEntry::stored(b"small.bin", b"x")])?;
    let nested_zip = build_zip(&[FixtureEntry::stored(
        b"nested.zip",
        b"opaque nested archive",
    )])?;
    let report = inspect_zip_at_depth(
        &nested_zip,
        ZipArtifactLimits {
            max_depth: 1,
            ..def
        },
        2,
    )?;
    assert_eq!(
        (
            report.entries.len(),
            report.entry_count,
            report.omitted_entry_count
        ),
        (0, 1, 1)
    );
    assert!(has_omission(
        &report,
        ZipArtifactOmissionReason::DepthLimit,
        1
    ));

    let zero_depth = ZipArtifactLimits {
        max_depth: 0,
        ..def
    };
    assert_eq!(
        inspect_zip_at_depth(&small, zero_depth, 0)?.extracted_entry_count,
        1
    );
    let blocked = inspect_zip_at_depth(&small, zero_depth, 1)?;
    assert_eq!(blocked.entries.len(), 0);
    assert!(has_omission(
        &blocked,
        ZipArtifactOmissionReason::DepthLimit,
        1
    ));
    Ok(())
}

#[test]
fn extreme_zero_and_inconsistent_limits_and_counts() -> TestResult {
    let def = ZipArtifactLimits::default();
    let small = build_zip(&[FixtureEntry::stored(b"small.bin", b"x")])?;

    let max_limits = ZipArtifactLimits {
        max_archive_bytes: usize::MAX,
        max_entries: usize::MAX,
        max_entry_expanded_bytes: usize::MAX,
        max_total_expanded_bytes: usize::MAX,
        max_depth: usize::MAX,
    };
    let report = inspect_zip_at_depth(&small, max_limits, MAX_ZIP_DEPTH.saturating_add(1))?;
    assert_eq!((report.entries.len(), report.extracted_entry_count), (1, 1));

    for limits in [
        ZipArtifactLimits {
            max_archive_bytes: 0,
            ..def
        },
        ZipArtifactLimits {
            max_entries: 0,
            ..def
        },
        ZipArtifactLimits {
            max_entry_expanded_bytes: 0,
            ..def
        },
    ] {
        assert!(inspect_zip_with_limits(&small, limits).is_err());
    }

    let mut bad = small;
    let offset = bad.len().checked_sub(14).ok_or("ZIP end record missing")?;
    bad.get_mut(offset..offset + 2)
        .ok_or("ZIP entry count missing")?
        .copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(matches!(
        inspect_zip_with_limits(&bad, def),
        Err(ZipArtifactError::InvalidArchive)
    ));
    Ok(())
}
