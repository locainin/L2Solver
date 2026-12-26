use super::super::{ExpansionLimits, ExpansionService};
use l2_workbench::{evidence::Case, job::MemoryBudget};
use std::error::Error;

fn minimal_stored_zip(name: &[u8], body: &[u8]) -> Vec<u8> {
    let crc = crc32_ieee(body);
    let name_len = u16::try_from(name.len()).unwrap_or(0);
    let body_len = u32::try_from(body.len()).unwrap_or(0);
    let mut zip = Vec::new();
    // Local file header
    zip.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
    zip.extend_from_slice(&20_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&body_len.to_le_bytes());
    zip.extend_from_slice(&body_len.to_le_bytes());
    zip.extend_from_slice(&name_len.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(body);
    let cd_offset = u32::try_from(zip.len()).unwrap_or(0);
    // Central directory header
    zip.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
    zip.extend_from_slice(&20_u16.to_le_bytes());
    zip.extend_from_slice(&20_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&body_len.to_le_bytes());
    zip.extend_from_slice(&body_len.to_le_bytes());
    zip.extend_from_slice(&name_len.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u32.to_le_bytes());
    zip.extend_from_slice(&0_u32.to_le_bytes());
    zip.extend_from_slice(name);
    let cd_size = u32::try_from(zip.len()).unwrap_or(0) - cd_offset;
    // End of central directory
    zip.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip.extend_from_slice(&1_u16.to_le_bytes());
    zip.extend_from_slice(&1_u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0_u16.to_le_bytes());
    zip
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[test]
fn zip_member_exceeding_half_work_budget_is_not_double_charged() -> Result<(), Box<dyn Error>> {
    let member_body = vec![b'A'; 150];
    let zip_bytes = minimal_stored_zip(b"payload.txt", &member_body);
    let mut case = Case::new();
    let root = case.add_bytes_node("candidate", &zip_bytes, Vec::new(), serde_json::json!({}))?;
    let limits = ExpansionLimits {
        depth: 2,
        objects: 32,
        input_bytes: 16 * 1024,
        archive_entries: 16,
        member_bytes: 1024,
        zip_work_bytes: 200,
        retained_bytes: 16 * 1024,
    };
    let memory = MemoryBudget::new(8 * 1024 * 1024);
    let mut service = ExpansionService::new(&mut case, limits, Some(&memory));
    // Member (150 bytes) exceeds work_bytes / 2 (100 bytes), so double charging would omit it
    let outcome = service.probe_candidate_at_with_work(root, 0, 200)?;
    assert!(outcome.complete);
    assert_eq!(outcome.work_bytes, member_body.len());
    let has_member = case
        .nodes()
        .iter()
        .any(|node| node.kind == "archive_member");
    assert!(has_member, "valid ZIP member was dropped by double charge");
    Ok(())
}
