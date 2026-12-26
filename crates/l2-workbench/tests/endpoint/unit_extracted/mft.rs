use super::super::parse_mft;
use super::ATTRIBUTE_END;

fn put_slice(buf: &mut [u8], offset: usize, data: &[u8]) -> Result<(), &'static str> {
    let target = buf
        .get_mut(offset..offset + data.len())
        .ok_or("test buffer slice out of bounds")?;
    target.copy_from_slice(data);
    Ok(())
}

fn build_record_with_attributes(
    attributes: &[u8],
    extra_bytes_in_use: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut record = vec![0_u8; 1024];
    put_slice(&mut record, 0, b"FILE")?;
    // Update sequence array at offset 48, 3 entries (sequence + 2 sectors)
    put_slice(&mut record, 4, &48_u16.to_le_bytes())?;
    put_slice(&mut record, 6, &3_u16.to_le_bytes())?;
    put_slice(&mut record, 16, &1_u16.to_le_bytes())?;
    put_slice(&mut record, 20, &56_u16.to_le_bytes())?;
    put_slice(&mut record, 22, &1_u16.to_le_bytes())?;
    let bytes_in_use =
        u32::try_from(56 + attributes.len() + extra_bytes_in_use).map_err(|_| "u32")?;
    put_slice(&mut record, 24, &bytes_in_use.to_le_bytes())?;
    put_slice(&mut record, 28, &1024_u32.to_le_bytes())?;
    put_slice(&mut record, 44, &5_u32.to_le_bytes())?;
    put_slice(&mut record, 56, attributes)?;
    let usa_seq: u16 = 0x1234;
    put_slice(&mut record, 48, &usa_seq.to_le_bytes())?;
    let s1: [u8; 2] = record
        .get(510..512)
        .ok_or("s1")?
        .try_into()
        .map_err(|_| "s1")?;
    let s2: [u8; 2] = record
        .get(1022..1024)
        .ok_or("s2")?
        .try_into()
        .map_err(|_| "s2")?;
    put_slice(&mut record, 50, &s1)?;
    put_slice(&mut record, 52, &s2)?;
    put_slice(&mut record, 510, &usa_seq.to_le_bytes())?;
    put_slice(&mut record, 1022, &usa_seq.to_le_bytes())?;
    Ok(record)
}

#[test]
fn parses_named_index_root_attribute_u8_name_length() -> Result<(), Box<dyn std::error::Error>> {
    // Construct a resident $INDEX_ROOT (0x90) named "$I30" (4 UTF-16 chars, name_offset = 0x18)
    let mut attrs = Vec::new();
    let mut named = vec![0_u8; 40];
    put_slice(&mut named, 0, &0x90_u32.to_le_bytes())?;
    put_slice(&mut named, 4, &40_u32.to_le_bytes())?;
    put_slice(&mut named, 8, &[0, 4])?; // resident, name_length = 4
    put_slice(&mut named, 10, &24_u16.to_le_bytes())?; // name_offset = 0x18
    for (i, ch) in "$I30".encode_utf16().enumerate() {
        put_slice(&mut named, 24 + i * 2, &ch.to_le_bytes())?;
    }
    attrs.extend_from_slice(&named);
    attrs.extend_from_slice(&ATTRIBUTE_END.to_le_bytes());

    let raw = build_record_with_attributes(&attrs, 0)?;
    let report = parse_mft(&raw)?;
    assert_eq!(report.records_seen, 1);
    assert_eq!(report.records.len(), 1);
    assert_eq!(
        report.records.first().map(|record| record.record_number),
        Some(5)
    );
    Ok(())
}

#[test]
fn rejects_slack_bytes_past_bytes_in_use_as_end_marker() -> Result<(), &'static str> {
    let mut attrs = vec![0_u8; 24];
    put_slice(&mut attrs, 0, &0x80_u32.to_le_bytes())?;
    put_slice(&mut attrs, 4, &24_u32.to_le_bytes())?;
    let mut raw = build_record_with_attributes(&attrs, 2)?;
    put_slice(&mut raw, 56 + 24, &ATTRIBUTE_END.to_le_bytes())?;
    assert!(parse_mft(&raw).is_err());
    Ok(())
}
