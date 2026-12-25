use crate::support::TestResult;
use l2_workbench::{
    behavior::{BehaviorConfig, BehaviorKind, BehaviorReport, analyze_case},
    evidence::{Case, EvidenceStatus, SourceRange},
    sha256,
};
use serde_json::json;

fn analyze_stream(stream: &[u8]) -> TestResult<(u64, BehaviorReport)> {
    let mut case = Case::new();
    let source = case.add_source(
        "generic-stream.bin",
        "stream",
        u64::try_from(stream.len())?,
        &sha256(stream),
        None,
    )?;
    let stream_blob = case.add_blob(stream)?;
    let run = case.add_node(
        "tcp_byte_run",
        Some(&stream_blob),
        vec![SourceRange {
            source,
            packet: Some(1),
            offset: 0,
            length: u64::try_from(stream.len())?,
        }],
        json!({
            "offset": 0,
            "length": stream.len(),
            "start_known": true,
            "end_observed": true,
            "generation_ambiguous": false,
        }),
    )?;
    Ok((run, analyze_case(&case, &BehaviorConfig::default())?))
}

#[test]
fn smb2_file_times_padded_offsets_and_negative_filetime() -> TestResult {
    let message = smb2_file_basic_set()?;
    let (run, report) = analyze_stream(&message)?;
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == BehaviorKind::Smb2FileBasicInfoSetRequest)
        .ok_or("SMB2 SET_INFO candidate missing")?;

    assert_eq!(finding.node_ids, [run]);
    for (ptr, expected) in [
        ("/file_id", json!("000102030405060708090a0b0c0d0e0f")),
        ("/operation_result", json!("unresolved")),
        ("/timestamps/0/raw_ticks", json!(0)),
        ("/timestamps/0/meaning", json!("no_change")),
        ("/timestamps/1/raw_ticks", json!(111)),
        ("/timestamps/1/meaning", json!("literal_time_request")),
        ("/timestamps/3/raw_ticks", json!(u64::MAX)),
        ("/timestamps/3/meaning", json!("disable_future_updates")),
        ("/timestamps/1/stream_range/offset", json!(108)),
        ("/timestamps/1/stream_range/length", json!(8)),
    ] {
        assert_eq!(finding.details.pointer(ptr), Some(&expected), "ptr {ptr}");
    }
    assert_eq!(
        finding.source_ranges.first().map(|r| r.packet),
        Some(Some(1))
    );

    // Padded buffer updates both stream and source offsets
    let mut padded = smb2_file_basic_set()?;
    padded.splice(100..100, [0xaa, 0xbb, 0xcc, 0xdd]);
    write_field(&mut padded, 3, &140_u8.to_be_bytes())?;
    write_field(&mut padded, 76, &100_u16.to_le_bytes())?;
    let (_, report) = analyze_stream(&padded)?;
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == BehaviorKind::Smb2FileBasicInfoSetRequest)
        .ok_or("padded SMB2 SET_INFO candidate missing")?;
    assert_eq!(
        (
            finding.details.pointer("/timestamps/1/stream_range/offset"),
            finding
                .details
                .pointer("/timestamps/1/source_ranges/0/offset")
        ),
        (Some(&json!(112)), Some(&json!(112)))
    );

    // Negative FILETIME is not classified as a literal timestamp
    let mut negative = smb2_file_basic_set()?;
    write_field(&mut negative, 116, &(u64::MAX - 2).to_le_bytes())?;
    let (_, report) = analyze_stream(&negative)?;
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == BehaviorKind::Smb2FileBasicInfoSetRequest)
        .ok_or("negative FILETIME SMB2 SET_INFO candidate missing")?;
    assert_eq!(
        finding.details.pointer("/timestamps/2/meaning"),
        Some(&json!("invalid_negative_time_request"))
    );
    Ok(())
}

#[test]
fn smb2_malformed_truncated_and_trailing_frames_report_unparsed_ranges() -> TestResult {
    let mut truncated = smb2_file_basic_set()?;
    truncated.pop();
    let mut bad_netbios = smb2_file_basic_set()?;
    let length_byte = bad_netbios.get_mut(3).ok_or("NetBIOS header incomplete")?;
    *length_byte = length_byte.wrapping_add(1);
    let mut bad_info = smb2_file_basic_set()?;
    write_field(&mut bad_info, 72, &39_u32.to_le_bytes())?;

    for bytes in [truncated, bad_netbios, bad_info] {
        let (run, report) = analyze_stream(&bytes)?;
        assert!(report.findings.iter().all(|f| {
            f.kind != BehaviorKind::Smb2FileBasicInfoSetRequest || f.node_ids != [run]
        }));
        assert!(report.findings.iter().any(|f| {
            f.kind == BehaviorKind::Smb2UnparsedRange
                && f.status == EvidenceStatus::Unresolved
                && f.node_ids == [run]
        }));
    }

    // Trailing partial frame after a valid SMB2 message is reported at exact stream offset
    let mut trailing = smb2_file_basic_set()?;
    let frame_offset = trailing.len();
    trailing.extend_from_slice(&[0x7f, 0x55]);
    let (run, report) = analyze_stream(&trailing)?;
    let unparsed = report
        .findings
        .iter()
        .find(|f| f.kind == BehaviorKind::Smb2UnparsedRange)
        .ok_or("trailing partial frame was not reported")?;
    assert_eq!(unparsed.node_ids, [run]);
    assert_eq!(
        unparsed.details.get("stream_range"),
        Some(&json!({"offset": frame_offset, "length": 2}))
    );
    Ok(())
}

fn smb2_file_basic_set() -> TestResult<Vec<u8>> {
    let mut smb = vec![0; 64 + 32 + 40];
    write_field(&mut smb, 0, b"\xfeSMB")?;
    write_field(&mut smb, 4, &64_u16.to_le_bytes())?;
    write_field(&mut smb, 12, &0x0011_u16.to_le_bytes())?;
    write_field(&mut smb, 24, &9_u64.to_le_bytes())?;
    write_field(&mut smb, 64, &33_u16.to_le_bytes())?;
    write_field(&mut smb, 66, &[1])?;
    write_field(&mut smb, 67, &[4])?;
    write_field(&mut smb, 68, &40_u32.to_le_bytes())?;
    write_field(&mut smb, 72, &96_u16.to_le_bytes())?;
    for index in 0..16 {
        let byte = smb.get_mut(80 + index).ok_or("file id fixture too short")?;
        *byte = u8::try_from(index)?;
    }
    let buffer = smb.get_mut(96..128).ok_or("timestamp fixture too short")?;
    for (target, timestamp) in buffer
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([0, 111, 222, u64::MAX])
    {
        target.copy_from_slice(&timestamp.to_le_bytes());
    }
    let mut frame = vec![0, 0, 0, u8::try_from(smb.len())?];
    frame.extend_from_slice(&smb);
    Ok(frame)
}

fn write_field(bytes: &mut [u8], offset: usize, value: &[u8]) -> TestResult {
    let end = offset.checked_add(value.len()).ok_or("offset overflow")?;
    bytes
        .get_mut(offset..end)
        .ok_or("fixture field is out of bounds")?
        .copy_from_slice(value);
    Ok(())
}
