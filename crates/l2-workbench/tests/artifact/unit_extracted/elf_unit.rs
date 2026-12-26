use super::super::{ArtifactError, inspect, test_support as support};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

fn minimal_be64_elf() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = vec![0_u8; 0x120];
    let writes: &[(usize, &[u8])] = &[
        (0, b"\x7fELF\x02\x02\x01"),
        (16, &2_u16.to_be_bytes()),
        (18, &21_u16.to_be_bytes()),
        (20, &1_u32.to_be_bytes()),
        (24, &0x0040_0004_u64.to_be_bytes()),
        (32, &64_u64.to_be_bytes()),
        (52, &64_u16.to_be_bytes()),
        (54, &56_u16.to_be_bytes()),
        (56, &1_u16.to_be_bytes()),
        // PT_LOAD with PF_R | PF_X (5) at p_offset = 0x100
        (64, &1_u32.to_be_bytes()),
        (68, &5_u32.to_be_bytes()),
        (72, &0x100_u64.to_be_bytes()),
        (80, &0x0040_0000_u64.to_be_bytes()),
        (88, &0x0040_0000_u64.to_be_bytes()),
        (96, &16_u64.to_be_bytes()),
        (104, &16_u64.to_be_bytes()),
        (112, &0x1000_u64.to_be_bytes()),
    ];
    for &(offset, data) in writes {
        bytes
            .get_mut(offset..offset + data.len())
            .ok_or("BE64 ELF fixture range outside buffer")?
            .copy_from_slice(data);
    }
    Ok(bytes)
}

#[test]
fn elf64_p_flags_reads_u32_without_overlapping_p_offset() -> TestResult {
    let le = support::minimal_elf()?;
    let le_report = inspect(&le)?;
    let le_mapping = le_report.mappings.first().ok_or("missing LE64 mapping")?;
    assert_eq!((le_mapping.flags, le_mapping.executable), (5, true));
    let le_load = le_report
        .sections
        .iter()
        .find(|section| section.name == "LOAD[0]")
        .ok_or("missing LE64 LOAD[0]")?;
    assert_eq!(le_load.flags, 5);

    let be = minimal_be64_elf()?;
    let be_report = inspect(&be)?;
    let be_mapping = be_report.mappings.first().ok_or("missing BE64 mapping")?;
    assert_eq!((be_mapping.flags, be_mapping.executable), (5, true));
    assert_eq!(
        be_report.entrypoint.as_ref().and_then(|e| e.file_offset),
        Some(0x104)
    );
    assert_eq!(
        be_report.executable_file_offset_for_address(0x0040_0004, 4)?,
        0x104
    );
    Ok(())
}

#[test]
fn elf_entrypoint_requires_executable_load_segment() -> TestResult {
    let mut non_exec = support::minimal_elf()?;
    // Clear PF_X (leave PF_R = 4) on the sole PT_LOAD segment
    support::put_u32(&mut non_exec, 68, 4)?;
    assert_eq!(
        inspect(&non_exec).err(),
        Some(ArtifactError::UnmappedAddress {
            address: 0x0040_0004,
            length: 1,
        })
    );
    Ok(())
}

#[test]
fn elf_extended_counts_reject_missing_section_table() -> TestResult {
    for field_offset in [56_usize, 62] {
        let mut image = support::minimal_elf()?;
        // Zero e_shoff while requesting extended counts via PN_XNUM or SHN_XINDEX
        support::put_u64(&mut image, 40, 0)?;
        support::put_u16(&mut image, 60, 0)?;
        support::put_u16(&mut image, field_offset, 0xffff)?;
        assert_eq!(
            inspect(&image).err(),
            Some(ArtifactError::InvalidHeader {
                field: "ELF section table offset",
            })
        );
    }
    Ok(())
}
