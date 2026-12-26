use super::*;

pub(super) const LLDP_CAPTURE: &[u8] = captures::LLDP;
pub(super) const STP_CAPTURE: &[u8] = captures::LINUX_STP;

pub(super) fn open_test_cache(directory: &std::path::Path) -> Result<Cache, Box<dyn Error>> {
    Ok(Cache::open_at(
        directory.join("cache"),
        directory.join("state"),
        256 * 1024 * 1024,
    )?)
}

pub(super) fn source_alias_key(
    fingerprint: &l2_workbench::job::cache::SourceFingerprint,
) -> Result<StageKey, Box<dyn Error>> {
    Ok(StageKey::new(
        "capture_source",
        SCHEMA_VERSION,
        "pcap-source-alias-v2",
        &json!({}),
        &SourceIdentity::Fast(fingerprint.sample_hint()),
        &[],
    )?)
}

pub(super) fn source_index_key(identity: &SourceIdentity) -> Result<StageKey, Box<dyn Error>> {
    Ok(StageKey::new(
        "capture_index",
        SCHEMA_VERSION,
        "pcap-index-v3",
        &json!({}),
        identity,
        &[],
    )?)
}

pub(super) fn single_flow_capture() -> Vec<u8> {
    let mut capture = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    capture.extend_from_slice(&[0; 8]);
    capture.extend_from_slice(&65_535_u32.to_le_bytes());
    capture.extend_from_slice(&1_u32.to_le_bytes());

    // Keep the fixture as explicit Ethernet, IPv4, and TCP header bytes
    let mut frame = vec![0_u8; 12];
    frame.extend_from_slice(&0x0800_u16.to_be_bytes());
    frame.extend_from_slice(&[
        0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 10, 192, 0, 2, 20,
    ]);
    frame.extend_from_slice(&[
        0x9c, 0x40, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0x04, 0, 0, 0, 0, 0,
    ]);
    capture.extend_from_slice(&1_u32.to_le_bytes());
    capture.extend_from_slice(&0_u32.to_le_bytes());
    capture.extend_from_slice(&54_u32.to_le_bytes());
    capture.extend_from_slice(&54_u32.to_le_bytes());
    capture.extend_from_slice(&frame);
    capture
}

pub(super) fn capture_with_lldp_and_tcp() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut lldp_source = CaptureSource::new(Cursor::new(LLDP_CAPTURE))?;
    let lldp = lldp_source
        .next_packet()?
        .ok_or("LLDP packet fixture is empty")?;
    let frame = lldp.bytes();
    let length = u32::try_from(frame.len())?;
    let mut capture = single_flow_capture();
    capture.extend_from_slice(&2_u32.to_le_bytes());
    capture.extend_from_slice(&0_u32.to_le_bytes());
    capture.extend_from_slice(&length.to_le_bytes());
    capture.extend_from_slice(&length.to_le_bytes());
    capture.extend_from_slice(frame);
    Ok(capture)
}

pub(super) fn cooked_flow_capture() -> Result<Vec<u8>, Box<dyn Error>> {
    let ethernet = single_flow_capture();
    let mut cooked = vec![0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 8, 0];
    cooked.extend_from_slice(ethernet.get(54..).ok_or("missing IP fixture")?);
    let mut bytes = ethernet.get(..40).ok_or("missing capture header")?.to_vec();
    bytes
        .get_mut(20..24)
        .ok_or("missing link type")?
        .copy_from_slice(&113_u32.to_le_bytes());
    let length = u32::try_from(cooked.len())?;
    bytes
        .get_mut(32..36)
        .ok_or("missing captured length")?
        .copy_from_slice(&length.to_le_bytes());
    bytes
        .get_mut(36..40)
        .ok_or("missing original length")?
        .copy_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&cooked);
    Ok(bytes)
}
