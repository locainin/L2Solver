use std::{error::Error, mem::size_of};

use crate::{
    artifact::{
        ArtifactError, ArtifactReference, ArtifactReport, ArtifactSection, FileMapping,
        elf::SectionHeader,
        inspect::{InspectMemoryError, inspect, inspect_with_memory, legacy_error},
        test_support as support,
    },
    job::{MemoryBudget, MemoryClass, MemoryError},
};

type TestResult = Result<(), Box<dyn Error>>;

fn retained_report_bytes(report: &ArtifactReport) -> usize {
    report.sha256.capacity()
        + report.architecture.capacity()
        + report.sections.capacity() * size_of::<ArtifactSection>()
        + report.mappings.capacity() * size_of::<FileMapping>()
        + report.references.capacity() * size_of::<ArtifactReference>()
        + report.limitations.capacity() * size_of::<&'static str>()
        + report
            .sections
            .iter()
            .map(|s| s.name.capacity())
            .sum::<usize>()
        + report
            .references
            .iter()
            .map(|r| r.name.capacity() + r.library.as_ref().map_or(0, String::capacity))
            .sum::<usize>()
}

fn measure_peak(image: &[u8], limit: u64) -> Result<u64, Box<dyn Error>> {
    let budget = MemoryBudget::new(limit);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(image, &mut lease)?;
    let peak = budget.snapshot()?.peak_bytes;
    drop((report, lease));
    Ok(peak)
}

fn assert_limit_denied(image: &[u8], limit: u64, initial: u64) -> TestResult {
    let budget = MemoryBudget::new(limit);
    let mut lease = budget.try_reserve(MemoryClass::Executor, initial)?;
    assert!(matches!(
        inspect_with_memory(image, &mut lease),
        Err(InspectMemoryError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(
        (lease.bytes(), budget.snapshot()?.used_bytes),
        (initial, initial)
    );
    Ok(())
}

fn set_elf_symtab(
    image: &mut [u8],
    sym_off: usize,
    sym_len: usize,
    str_off: usize,
    str_len: usize,
) -> TestResult {
    for (offset, value) in [
        (0x200 + 3 * 64 + 24, sym_off),
        (0x200 + 3 * 64 + 32, sym_len),
        (0x200 + 4 * 64 + 24, str_off),
        (0x200 + 4 * 64 + 32, str_len),
    ] {
        support::put_u64(image, offset, u64::try_from(value)?)?;
    }
    Ok(())
}

fn pe_with_export_and_import() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut image = support::minimal_pe()?;
    for (offset, value) in [
        (0x98 + 96, 0x1100),
        (0x98 + 96 + 4, 40),
        (0x300 + 20, 1),
        (0x300 + 24, 1),
        (0x300 + 28, 0x1130),
        (0x300 + 32, 0x1134),
        (0x300 + 36, 0x1138),
        (0x330, 0x1000),
        (0x334, 0x1140),
    ] {
        support::put_u32(&mut image, offset, value)?;
    }
    image
        .get_mut(0x340..0x349)
        .ok_or("PE export name outside fixture")?
        .copy_from_slice(b"exported\0");
    Ok(image)
}

fn repeated_long_elf_symbols(distinct_addresses: bool) -> Result<(Vec<u8>, usize), Box<dyn Error>> {
    let mut image = support::minimal_elf()?;
    let sym_start = 0x400_usize;
    let count = 257_usize;
    let sym_bytes = (count + 1) * 24;
    let str_start = sym_start + sym_bytes;
    image.resize(str_start + 4_097, 0);
    set_elf_symtab(&mut image, sym_start, sym_bytes, str_start, 4_097)?;
    image
        .get_mut(str_start + 1..str_start + 4_096)
        .ok_or("symbol string table outside fixture")?
        .fill(b'S');
    for index in 1..=count {
        let off = sym_start + index * 24;
        support::put_u32(&mut image, off, 1)?;
        support::put_u16(&mut image, off + 6, 1)?;
        let addr = 0x0040_0004
            + if distinct_addresses {
                u64::try_from(index)?
            } else {
                0
            };
        support::put_u64(&mut image, off + 8, addr)?;
    }
    Ok((image, sym_start))
}

#[test]
fn tiny_pe_elf_reports_rejection_and_empty_tables() -> TestResult {
    assert_eq!(
        legacy_error(InspectMemoryError::Allocation),
        ArtifactError::AllocationFailure
    );

    for image in [support::minimal_pe()?, support::minimal_elf()?] {
        let expected = inspect(&image)?;
        let budget = MemoryBudget::new(16_384);
        let mut lease = budget.try_reserve(MemoryClass::Executor, 37)?;
        let report = inspect_with_memory(&image, &mut lease)?;
        assert_eq!(report, expected);
        assert_eq!(
            lease.bytes(),
            37 + u64::try_from(retained_report_bytes(&report))?
        );
        assert_eq!(budget.snapshot()?.used_bytes, lease.bytes());
        assert!(budget.snapshot()?.peak_bytes < 16_384);
        drop((report, lease));
        assert_eq!(budget.snapshot()?.used_bytes, 0);
        assert_limit_denied(&image, 32, 17)?;
    }

    let zero = MemoryBudget::new(0);
    let mut lease = zero.try_reserve(MemoryClass::Executor, 0)?;
    for bytes in [b"".as_slice(), b"not an executable"] {
        assert!(matches!(
            inspect_with_memory(bytes, &mut lease),
            Err(InspectMemoryError::Format(ArtifactError::UnsupportedFormat))
        ));
        assert_eq!((lease.bytes(), zero.snapshot()?.rejected), (0, 0));
    }

    let mut empty_elf = support::minimal_elf()?;
    for off in [24, 40] {
        support::put_u64(&mut empty_elf, off, 0)?;
    }
    for off in [56, 60, 62] {
        support::put_u16(&mut empty_elf, off, 0)?;
    }
    let budget = MemoryBudget::new(512);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&empty_elf, &mut lease)?;
    assert_eq!(
        (
            report.sections.len(),
            report.mappings.len(),
            report.references.len()
        ),
        (0, 0, 0)
    );
    assert_eq!(report, inspect(&empty_elf)?);
    assert!(budget.snapshot()?.peak_bytes < 512);
    Ok(())
}

#[test]
fn malformed_images_release_partial_storage_and_preserve_format_errors() -> TestResult {
    let mut bad_elf = support::minimal_elf()?;
    support::put_u32(&mut bad_elf, 0x200 + 4 * 64, 999)?;
    let mut bad_pe = support::minimal_pe()?;
    support::put_u32(&mut bad_pe, 0x254 + 12, 0x1080)?;

    for image in [bad_elf, bad_pe] {
        let expected = inspect(&image)
            .err()
            .ok_or("fixture must fail format check")?;
        let budget = MemoryBudget::new(16_384);
        let mut lease = budget.try_reserve(MemoryClass::Executor, 23)?;
        assert!(matches!(
            inspect_with_memory(&image, &mut lease),
            Err(InspectMemoryError::Format(e)) if e == expected
        ));
        let snap = budget.snapshot()?;
        assert_eq!((lease.bytes(), snap.used_bytes), (23, 23));
        assert!(snap.peak_bytes > 23);
    }

    let mut bad_export = pe_with_export_and_import()?;
    support::put_u16(&mut bad_export, 0x338, 1)?;
    let budget = MemoryBudget::new(16_384);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 13)?;
    assert!(matches!(
        inspect_with_memory(&bad_export, &mut lease),
        Err(InspectMemoryError::Format(ArtifactError::InvalidHeader {
            field: "PE export ordinal",
        }))
    ));
    assert_eq!((lease.bytes(), budget.snapshot()?.used_bytes), (13, 13));
    Ok(())
}

#[test]
fn pe_name_decoding_ordinals_and_growth_admission() -> TestResult {
    let short_pe = support::minimal_pe()?;
    let short_peak = measure_peak(&short_pe, 32_768)?;
    let mut long_pe = short_pe;
    long_pe.resize(0x2c2 + 4_096, 0);
    long_pe
        .get_mut(0x2c2..0x2c2 + 4_095)
        .ok_or("long import name outside fixture")?
        .fill(b'N');
    assert_limit_denied(&long_pe, short_peak, 0)?;

    let small_elf = support::minimal_elf()?;
    let small_peak = measure_peak(&small_elf, 32_768)?;
    let mut large_elf = small_elf;
    large_elf.resize(0x200 + 50 * 64, 0);
    support::put_u16(&mut large_elf, 60, 50)?;
    assert_limit_denied(&large_elf, small_peak, 0)?;

    let mut utf8_pe = support::minimal_pe()?;
    let sec_name = [b'x', 0xff, 0xfe, 0xf0, 0x9f];
    let imp_name = [b'Q', 0xc2, 0x80, 0xff, 0xfe, 0xf0, 0x9f, b'Y'];
    let sec = 0x98 + 224;
    utf8_pe
        .get_mut(sec..sec + 8)
        .ok_or("PE section outside fixture")?
        .fill(0);
    utf8_pe
        .get_mut(sec..sec + sec_name.len())
        .ok_or("PE section outside fixture")?
        .copy_from_slice(&sec_name);
    utf8_pe
        .get_mut(0x2c2..0x2c2 + imp_name.len() + 1)
        .ok_or("PE import outside fixture")?
        .fill(0);
    utf8_pe
        .get_mut(0x2c2..0x2c2 + imp_name.len())
        .ok_or("PE import outside fixture")?
        .copy_from_slice(&imp_name);
    let budget = MemoryBudget::new(16_384);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&utf8_pe, &mut lease)?;
    assert_eq!(
        report.sections.first().ok_or("missing PE section")?.name,
        String::from_utf8_lossy(&sec_name)
    );
    assert_eq!(
        report.references.first().ok_or("missing PE import")?.name,
        String::from_utf8_lossy(&imp_name)
    );

    let mut zero_ord = support::minimal_pe()?;
    support::put_u16(&mut zero_ord, 0x84, 0)?;
    support::put_u32(&mut zero_ord, 0x2b0, 0x8000_0000)?;
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&zero_ord, &mut lease)?;
    assert_eq!(report.architecture, "pe_machine_0");
    assert_eq!(
        report.references.first().map(|r| r.name.as_str()),
        Some("#0")
    );
    assert_eq!(report, inspect(&zero_ord)?);
    Ok(())
}

#[test]
fn overlapping_elf_and_pe_vector_charges_and_source_order() -> TestResult {
    let elf = support::minimal_elf()?;
    let budget = MemoryBudget::new(32_768);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&elf, &mut lease)?;
    let node =
        crate::allocation::btree_node_bytes::<(u8, String, Option<u64>), ArtifactReference>()
            .ok_or("ELF symbol index charge overflow")?;
    let overlap = node
        + 5 * size_of::<SectionHeader>()
        + 5 * size_of::<ArtifactSection>()
        + 2 * size_of::<ArtifactReference>();
    assert!(budget.snapshot()?.peak_bytes >= u64::try_from(overlap)?);
    assert_eq!(
        (report.references.len(), budget.snapshot()?.used_bytes),
        (2, lease.bytes())
    );

    let mut pe6 = support::minimal_pe()?;
    support::put_u32(&mut pe6, 0x240, 0x1100)?;
    for idx in 0..6 {
        support::put_u32(&mut pe6, 0x300 + idx * 4, 0x10c0)?;
    }
    let budget = MemoryBudget::new(32_768);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&pe6, &mut lease)?;
    assert_eq!(report.references.len(), 6);
    assert!(
        budget.snapshot()?.peak_bytes
            >= u64::try_from(12 * size_of::<ArtifactReference>() + 5 * 21)?
    );
    let retained = lease.bytes();
    drop((report, lease));
    assert_limit_denied(&pe6, retained, 0)?;

    let exp_pe = pe_with_export_and_import()?;
    let budget = MemoryBudget::new(16_384);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&exp_pe, &mut lease)?;
    let names: Vec<_> = report.references.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["exported", "send_packet"]);
    assert!(
        budget.snapshot()?.peak_bytes >= u64::try_from(9 * size_of::<ArtifactReference>() + 29)?
    );
    assert_eq!(report, inspect(&exp_pe)?);
    Ok(())
}

#[test]
fn shared_pressure_concurrent_input_and_worker_credit_accounting() -> TestResult {
    let pe = support::minimal_pe()?;
    let budget = MemoryBudget::new(16_384);
    let input_bytes = u64::try_from(pe.capacity())?;
    let input = budget.try_reserve(MemoryClass::Base, input_bytes)?;
    let mut output = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&pe, &mut output)?;
    assert!(output.bytes() >= u64::try_from(retained_report_bytes(&report))?);
    assert_eq!(budget.snapshot()?.used_bytes, input_bytes + output.bytes());
    assert!(budget.snapshot()?.peak_bytes >= input_bytes + output.bytes());
    drop((report, output));
    assert_eq!(budget.snapshot()?.used_bytes, input_bytes);
    drop(input);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let mut lease = budget.try_reserve(MemoryClass::Executor, 11)?;
    let report = inspect_with_memory(&pe, &mut lease)?;
    let before = lease.bytes();
    let blocker = budget.try_reserve(MemoryClass::Base, 16_384 - before)?;
    assert!(matches!(
        inspect_with_memory(&pe, &mut lease),
        Err(InspectMemoryError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(
        (lease.bytes(), budget.snapshot()?.used_bytes),
        (before, 16_384)
    );
    assert_eq!(report, inspect(&pe)?);
    drop((report, blocker, lease));

    let elf = support::minimal_elf()?;
    let root = MemoryBudget::new(65_536);
    let work = root.try_working_set(16_384)?;
    let snap = root.snapshot()?;
    let blocker = root.try_reserve(
        MemoryClass::Base,
        snap.limit_bytes - snap.used_bytes - snap.working_sets.reserved_bytes,
    )?;
    let mut lease = work.budget().try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&elf, &mut lease)?;
    assert_eq!(report, inspect(&elf)?);
    let snap = root.snapshot()?;
    assert_eq!(
        (
            snap.used_bytes + snap.working_sets.reserved_bytes,
            snap.rejected
        ),
        (65_536, 0)
    );
    drop((report, lease, blocker, work));
    assert_eq!(root.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn elf_symbol_dedup_text_limits_and_maximum_sorted_index() -> TestResult {
    let (dup_img, sym_start) = repeated_long_elf_symbols(false)?;
    let expected = inspect(&dup_img)?;
    let first = expected.references.first().ok_or("expected ELF symbol")?;
    assert_eq!(
        (
            expected.references.len(),
            first.record_range.offset,
            first.name.len()
        ),
        (1, sym_start + 24, 4_095)
    );
    let budget = MemoryBudget::new(32_768);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    assert_eq!(inspect_with_memory(&dup_img, &mut lease)?, expected);
    assert!(budget.snapshot()?.peak_bytes < 32_768);

    let (distinct_img, _) = repeated_long_elf_symbols(true)?;
    let limit_err = ArtifactError::LimitExceeded {
        field: "artifact reference text",
        maximum: 1_048_576,
    };
    assert_eq!(inspect(&distinct_img).err(), Some(limit_err.clone()));
    let big = MemoryBudget::new(8 * 1024 * 1024);
    let mut lease = big.try_reserve(MemoryClass::Executor, 29)?;
    assert!(matches!(
        inspect_with_memory(&distinct_img, &mut lease),
        Err(InspectMemoryError::Format(e)) if e == limit_err
    ));
    assert_eq!((lease.bytes(), big.snapshot()?.used_bytes), (29, 29));

    let mut max_img = support::minimal_elf()?;
    let sym_count = crate::artifact::MAX_REFERENCES;
    let sym_bytes = sym_count * 24;
    let str_start = sym_start + sym_bytes;
    max_img.resize(str_start, 0);
    let mut strings = vec![0];
    for idx in 1..sym_count {
        let name = format!("sym{idx:05}");
        let off = sym_start + idx * 24;
        support::put_u32(&mut max_img, off, u32::try_from(strings.len())?)?;
        support::put_u16(&mut max_img, off + 6, 1)?;
        support::put_u64(&mut max_img, off + 8, 0x0040_0004)?;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    set_elf_symtab(&mut max_img, sym_start, sym_bytes, str_start, strings.len())?;
    max_img.extend_from_slice(&strings);

    let max_budget = MemoryBudget::new(16 * 1024 * 1024);
    let mut lease = max_budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = inspect_with_memory(&max_img, &mut lease)?;
    assert_eq!(report.references.len(), sym_count - 1);
    assert_eq!(
        report.references.first().map(|s| s.name.as_str()),
        Some("sym00001")
    );
    assert_eq!(
        report.references.last().map(|s| s.name.as_str()),
        Some("sym16383")
    );
    assert!(report.references.windows(2).all(|pair| {
        pair.first()
            .zip(pair.last())
            .is_some_and(|(a, b)| a.name < b.name)
    }));
    assert_eq!(
        lease.bytes(),
        u64::try_from(retained_report_bytes(&report))?
    );
    Ok(())
}
