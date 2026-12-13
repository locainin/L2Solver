use l2_workbench::artifact::{self, ArtifactError, ArtifactFormat, ArtifactReferenceKind};
use std::error::Error;

use super::support::{minimal_elf, minimal_pe, put_u32, put_u64};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn elf_and_pe_inspection_extract_sections_entrypoints_and_imports() -> TestResult {
    let elf = minimal_elf()?;
    let report = artifact::inspect(&elf)?;
    let entry = report.entrypoint.as_ref().ok_or("ELF entry missing")?;
    assert_eq!(
        (
            report.format,
            report.sha256.as_str(),
            report.bitness,
            entry.address,
            entry.file_offset,
        ),
        (
            ArtifactFormat::Elf,
            l2_workbench::sha256(&elf).as_str(),
            64,
            0x0040_0004,
            Some(0x104)
        )
    );
    let text = report
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .ok_or("ELF .text missing")?;
    assert_eq!((text.file_offset, text.file_size), (Some(0x100), 16));
    let sym = report
        .references
        .iter()
        .find(|r| r.name == "network_send")
        .ok_or("undefined ELF symbol missing")?;
    assert_eq!(
        (sym.kind, sym.record_range.offset),
        (ArtifactReferenceKind::Import, 0x160 + 48)
    );
    assert!(sym.name_range.is_some());

    let pe = minimal_pe()?;
    let report = artifact::inspect(&pe)?;
    let entry = report.entrypoint.as_ref().ok_or("PE entry missing")?;
    assert_eq!(
        (
            report.format,
            report.bitness,
            entry.address,
            entry.file_offset
        ),
        (
            ArtifactFormat::PortableExecutable,
            32,
            0x0040_1000,
            Some(0x200)
        )
    );
    let imp = report
        .references
        .iter()
        .find(|r| r.kind == ArtifactReferenceKind::Import)
        .ok_or("PE import missing")?;
    assert_eq!(
        (
            imp.name.as_str(),
            imp.library.as_deref(),
            imp.record_range.offset,
            imp.library_range.as_ref().map(|r| (r.offset, r.length)),
            imp.name_range.as_ref().map(|r| (r.offset, r.length)),
        ),
        (
            "send_packet",
            Some("sample.dll"),
            0x2b0,
            Some((0x280, 10)),
            Some((0x2c2, 11))
        )
    );
    Ok(())
}

#[test]
fn malformed_oversized_and_non_load_elf_images() -> TestResult {
    let mut bad_elf = minimal_elf()?;
    put_u64(&mut bad_elf, 40, 0x1_0000)?;
    assert!(matches!(
        artifact::inspect(&bad_elf),
        Err(ArtifactError::InvalidRange { .. })
    ));

    let oversized = vec![0; artifact::MAX_ARTIFACT_BYTES + 1];
    assert!(matches!(
        artifact::inspect(&oversized),
        Err(ArtifactError::ArtifactTooLarge { .. })
    ));

    let mut non_load = minimal_elf()?;
    put_u32(&mut non_load, 64, 4)?;
    put_u64(&mut non_load, 24, 0)?;
    put_u64(&mut non_load, 104, 0)?;
    let report = artifact::inspect(&non_load)?;
    assert!(report.entrypoint.is_none());
    assert!(report.sections.iter().all(|s| !s.name.starts_with("LOAD[")));
    Ok(())
}
