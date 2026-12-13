use super::zip_support::{FixtureEntry, build_zip, deflate};
use l2_workbench::{
    artifact::zip::{
        ZipArtifactEntry, ZipArtifactLimits, ZipArtifactOmissionReason, ZipArtifactReport,
        ZipEntryDataFailure, ZipMemoryError, ZipReadError, ZipReaderBudget, ZipReaderLimits,
        inspect_zip_at_depth_with_memory, inspect_zip_from_reader_with_source_sha256_and_memory,
    },
    job::{MemoryBudget, MemoryClass, MemoryError, MemoryLease},
};
use std::{error::Error, io::Cursor};

type TestResult = Result<(), Box<dyn Error>>;

fn inspect_slice(
    archive: &[u8],
    work: &mut usize,
    lease: &mut MemoryLease,
) -> Result<ZipArtifactReport, ZipMemoryError> {
    inspect_zip_at_depth_with_memory(archive, ZipArtifactLimits::default(), 0, work, lease)
}

fn inspect_reader(
    archive: &[u8],
    limits: ZipReaderLimits,
    work: &mut ZipReaderBudget,
    lease: &mut MemoryLease,
) -> Result<ZipArtifactReport, ZipReadError> {
    inspect_zip_from_reader_with_source_sha256_and_memory(
        &mut Cursor::new(archive),
        archive.len(),
        &l2_workbench::sha256(archive),
        limits,
        0,
        work,
        lease,
    )
}

const fn reader_budget(read: usize, expanded: usize) -> ZipReaderBudget {
    ZipReaderBudget {
        read_bytes_remaining: read,
        expanded_bytes_remaining: expanded,
    }
}

#[test]
fn high_expansion_members_remain_bounded_even_with_a_forged_size() -> TestResult {
    const EXPANDED: usize = 8 * 1024 * 1024;
    const LIMIT: usize = 64 * 1024;
    const FORGED_SIZE: usize = 32 * 1024;
    const MEMORY_LIMIT: u64 = 512 * 1024;
    const LATER: &[u8] = b"recoverable member";

    let payload = vec![0_u8; EXPANDED];
    let compressed = deflate(&payload)?;
    assert!(compressed.len() < EXPANDED / 100);
    let limits = ZipReaderLimits {
        archive: ZipArtifactLimits {
            max_entry_expanded_bytes: LIMIT,
            max_total_expanded_bytes: LIMIT,
            ..ZipArtifactLimits::default()
        },
        ..ZipReaderLimits::default()
    };
    for forged in [false, true] {
        let mut member = FixtureEntry::deflated(b"large.bin", &payload, compressed.clone());
        if forged {
            // Keep both ZIP headers consistent while understating the decoder output
            member = member.with_declared_sizes(compressed.len(), FORGED_SIZE);
        }
        let archive = build_zip(&[member, FixtureEntry::stored(b"later.txt", LATER)])?;
        let memory = MemoryBudget::new(MEMORY_LIMIT);
        let mut lease = memory.try_reserve(MemoryClass::Executor, 0)?;
        let mut work = reader_budget(1024 * 1024, LIMIT);
        let report = inspect_reader(&archive, limits, &mut work, &mut lease)?;
        let entry = report.entries.first().ok_or("archive member missing")?;
        let later = report.entries.get(1).ok_or("later member missing")?;
        let (omission, charged) = if forged {
            (
                ZipArtifactOmissionReason::EntryDataFailure {
                    index: 0,
                    failure: ZipEntryDataFailure::SizeMismatch,
                },
                FORGED_SIZE,
            )
        } else {
            (ZipArtifactOmissionReason::EntryExpandedByteLimit, 0)
        };
        assert_eq!(
            (entry.content.as_deref(), entry.omission),
            (None, Some(omission))
        );
        assert_eq!(later.content.as_deref(), Some(LATER));
        assert_eq!(
            (
                report.expanded_byte_count,
                report.expanded_work_byte_count,
                work.expanded_bytes_remaining,
            ),
            (
                LATER.len(),
                charged + LATER.len(),
                LIMIT - charged - LATER.len()
            )
        );
        assert!(memory.snapshot()?.peak_bytes <= MEMORY_LIMIT);
    }
    Ok(())
}

#[test]
fn slice_zip_memory_pressure_retention_and_rollback() -> TestResult {
    let archive = build_zip(&[FixtureEntry::stored(b"file", b"payload")])?;
    let tiny = MemoryBudget::new(6);
    let mut lease = tiny.try_reserve(MemoryClass::Executor, 0)?;
    let mut work = 100;
    assert!(matches!(
        inspect_slice(&archive, &mut work, &mut lease),
        Err(ZipMemoryError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(
        (work, lease.bytes(), tiny.snapshot()?.used_bytes),
        (100, 0, 0)
    );

    let budget = MemoryBudget::new(100_000);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_slice(&archive, &mut work, &mut lease)?;
    assert_eq!(
        report.entries.first().and_then(|e| e.content.as_deref()),
        Some(b"payload".as_slice())
    );
    let min = 64 + size_of::<ZipArtifactEntry>() + b"file".len() + b"payload".len();
    assert!(lease.bytes() >= u64::try_from(min)?);
    assert_eq!(work, 93);
    drop((report, lease));
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // Existing charge survives when a second inspection is denied under pressure
    let mut lease = budget.try_reserve(MemoryClass::Executor, 10)?;
    work = 100;
    let first = inspect_slice(&archive, &mut work, &mut lease)?;
    let retained = lease.bytes();
    let blocker = budget.try_reserve(MemoryClass::Publication, 100_000 - retained)?;
    assert!(matches!(
        inspect_slice(&archive, &mut work, &mut lease),
        Err(ZipMemoryError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!((lease.bytes(), work), (retained, 93));
    drop((first, blocker));
    lease.try_resize(10)?;
    assert_eq!(budget.snapshot()?.used_bytes, 10);
    Ok(())
}

#[test]
fn rejected_and_budgeted_members_charge_work_and_admit_deflate_buffer() -> TestResult {
    let payload = b"payload";
    let bad = build_zip(&[FixtureEntry::deflated(b"bad", payload, deflate(payload)?).with_crc(0)])?;
    let budget = MemoryBudget::new(100_000);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let mut work = 100;
    let report = inspect_slice(&bad, &mut work, &mut lease)?;
    assert_eq!((report.extracted_entry_count, work), (0, 93));
    assert!(lease.bytes() > 0);

    let two = build_zip(&[
        FixtureEntry::stored(b"first", b"one"),
        FixtureEntry::stored(b"second", b"two"),
    ])?;
    work = 5;
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_slice(&two, &mut work, &mut lease)?;
    assert_eq!(
        (
            report.extracted_entry_count,
            report.omitted_entry_count,
            work
        ),
        (1, 1, 2)
    );
    assert!(lease.bytes() >= 3);

    // Deflate input buffer admission fails cleanly while stored entry fits the same 8 KiB budget
    let compressed = build_zip(&[FixtureEntry::deflated(b"file", payload, deflate(payload)?)])?;
    let small = MemoryBudget::new(8 * 1024);
    let mut lease = small.try_reserve(MemoryClass::Executor, 0)?;
    work = 100;
    assert!(matches!(
        inspect_slice(&compressed, &mut work, &mut lease),
        Err(ZipMemoryError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!((work, lease.bytes()), (100, 0));
    let stored = build_zip(&[FixtureEntry::stored(b"file", payload)])?;
    let report = inspect_slice(&stored, &mut work, &mut lease)?;
    assert_eq!((report.extracted_entry_count, work), (1, 93));
    Ok(())
}

#[test]
fn seekable_zip_memory_limits_retention_and_slice_parity() -> TestResult {
    let archive = build_zip(&[FixtureEntry::stored(b"file", b"payload")])?;
    let zero = MemoryBudget::new(0);
    let mut lease = zero.try_reserve(MemoryClass::Executor, 0)?;
    let mut work = reader_budget(4096, 100);
    assert!(matches!(
        inspect_reader(&archive, ZipReaderLimits::default(), &mut work, &mut lease),
        Err(ZipReadError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!((work.expanded_bytes_remaining, lease.bytes()), (100, 0));

    let budget = MemoryBudget::new(100_000);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let mut read_limited = reader_budget(8, 100);
    assert!(matches!(
        inspect_reader(
            &archive,
            ZipReaderLimits::default(),
            &mut read_limited,
            &mut lease
        ),
        Err(ZipReadError::WorkLimit { .. })
    ));
    assert_eq!(
        (
            read_limited.expanded_bytes_remaining,
            lease.bytes(),
            budget.snapshot()?.used_bytes
        ),
        (100, 0, 0)
    );

    let big = MemoryBudget::new(1_000_000);
    let mut lease = big.try_reserve(MemoryClass::Executor, 0)?;
    let mut work = reader_budget(4096, 100);
    let report = inspect_reader(&archive, ZipReaderLimits::default(), &mut work, &mut lease)?;
    assert_eq!(
        report.entries.first().and_then(|e| e.content.as_deref()),
        Some(b"payload".as_slice())
    );
    let min = 64 + size_of::<ZipArtifactEntry>() + b"file".len() + b"payload".len();
    assert!(lease.bytes() >= u64::try_from(min)?);
    assert_eq!(work.expanded_bytes_remaining, 93);
    drop((report, lease));
    assert_eq!(big.snapshot()?.used_bytes, 0);

    let broken = b"broken";
    let mixed = build_zip(&[
        FixtureEntry::deflated(b"bad", broken, deflate(broken)?).with_crc(0),
        FixtureEntry::stored(b"good", b"payload"),
    ])?;
    let mut slice_lease = big.try_reserve(MemoryClass::Executor, 0)?;
    let mut reader_lease = big.try_reserve(MemoryClass::Executor, 0)?;
    let mut slice_work = 100;
    let mut reader_work = reader_budget(4096, 100);
    let slice = inspect_slice(&mixed, &mut slice_work, &mut slice_lease)?;
    let reader = inspect_reader(
        &mixed,
        ZipReaderLimits::default(),
        &mut reader_work,
        &mut reader_lease,
    )?;
    assert_eq!(slice, reader);
    assert_eq!(
        (
            slice_work,
            slice.extracted_entry_count,
            slice.omitted_entry_count
        ),
        (reader_work.expanded_bytes_remaining, 1, 1)
    );
    drop((slice, reader, slice_lease, reader_lease));
    assert_eq!(big.snapshot()?.used_bytes, 0);
    Ok(())
}
