use super::*;

pub(super) fn capture_from_frames(frames: &[Vec<u8>]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut capture = pcap_header();
    for (index, frame) in frames.iter().enumerate() {
        append_record(&mut capture, u32::try_from(index)?, frame)?;
    }
    Ok(capture)
}

pub(super) fn find_http_body(case: &Case, body: &[u8]) -> Result<Option<u64>, Box<dyn Error>> {
    for node in case.nodes() {
        if node.kind != "http_body"
            || node
                .details
                .get("status")
                .and_then(serde_json::Value::as_str)
                != Some("complete")
            || node
                .details
                .get("framing_complete")
                .and_then(serde_json::Value::as_bool)
                != Some(true)
        {
            continue;
        }
        let blob_id = node.blob.as_deref().ok_or("HTTP body has no byte object")?;
        let blob = case
            .blobs()
            .iter()
            .find(|blob| blob.id == blob_id)
            .ok_or("HTTP body byte object is missing")?;
        if blob.bytes == body {
            return Ok(Some(node.id));
        }
    }
    Ok(None)
}

pub(super) fn capture_with_late_http(
    filler_frame_count: usize,
    body: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut capture = pcap_header();

    let filler = filler_frame()?;
    for index in 0..filler_frame_count {
        append_record(&mut capture, u32::try_from(index)?, &filler)?;
    }
    let sequence = u32::try_from(filler_frame_count)?;
    append_record(&mut capture, sequence, &tcp_frame(100, 0x02, b"")?)?;
    let mut payload = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    payload.extend_from_slice(body);
    append_record(
        &mut capture,
        sequence.checked_add(1).ok_or("record number overflow")?,
        &tcp_frame(101, 0x18, &payload)?,
    )?;
    Ok(capture)
}

pub(super) fn tiny_png() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.write_header()?.write_image_data(&[1, 2, 3])?;
    }
    Ok(bytes)
}

pub(super) fn capture_with_flows(flow_count: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut capture = pcap_header();
    for index in 0..flow_count {
        let record = u32::try_from(index)?;
        let client_port = 10_000_u16
            .checked_add(u16::try_from(index)?)
            .ok_or("test flow port overflow")?;
        append_record(
            &mut capture,
            record,
            &tcp_frame_on_ports(client_port, 80, 100, 0x02, b"")?,
        )?;
    }
    Ok(capture)
}

pub(super) fn pcap_header() -> Vec<u8> {
    let mut capture = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    capture.extend_from_slice(&[0; 8]);
    capture.extend_from_slice(&l2_pcap::MAX_FRAME_LENGTH.to_le_bytes());
    capture.extend_from_slice(&1_u32.to_le_bytes());
    capture
}

pub(super) fn filler_frame() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = vec![0; usize::try_from(l2_pcap::MAX_FRAME_LENGTH)?];
    frame
        .get_mut(12..14)
        .ok_or("filler Ethernet frame is too short")?
        .copy_from_slice(&0x88b5_u16.to_be_bytes());
    Ok(frame)
}

pub(super) fn append_record(
    capture: &mut Vec<u8>,
    number: u32,
    frame: &[u8],
) -> Result<(), Box<dyn Error>> {
    capture.extend_from_slice(&1_u32.to_le_bytes());
    capture.extend_from_slice(&number.to_le_bytes());
    let length = u32::try_from(frame.len())?;
    capture.extend_from_slice(&length.to_le_bytes());
    capture.extend_from_slice(&length.to_le_bytes());
    capture.extend_from_slice(frame);
    Ok(())
}

pub(super) fn vlan_frame(frame: &[u8], vlan: u16) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut tagged = frame.get(..12).ok_or("missing Ethernet prefix")?.to_vec();
    tagged.extend_from_slice(&0x8100_u16.to_be_bytes());
    tagged.extend_from_slice(&vlan.to_be_bytes());
    tagged.extend_from_slice(frame.get(12..).ok_or("missing EtherType")?);
    Ok(tagged)
}

pub(super) fn tcp_frame(
    sequence: u32,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    tcp_frame_on_ports(40_000, 80, sequence, flags, payload)
}

pub(super) fn tcp_frame_on_ports(
    client_port: u16,
    server_port: u16,
    sequence: u32,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let tcp_length = 20_usize
        .checked_add(payload.len())
        .ok_or("TCP length overflow")?;
    let ip_length = 20_usize
        .checked_add(tcp_length)
        .ok_or("IPv4 length overflow")?;
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
    frame.extend_from_slice(&u16::try_from(ip_length)?.to_be_bytes());
    frame.extend_from_slice(&1_u16.to_be_bytes());
    frame.extend_from_slice(&0_u16.to_be_bytes());
    frame.extend_from_slice(&[64, 6, 0, 0]);
    frame.extend_from_slice(&[192, 0, 2, 10, 192, 0, 2, 20]);
    frame.extend_from_slice(&client_port.to_be_bytes());
    frame.extend_from_slice(&server_port.to_be_bytes());
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(&0_u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, flags]);
    frame.extend_from_slice(&1024_u16.to_be_bytes());
    frame.extend_from_slice(&[0; 4]);
    frame.extend_from_slice(payload);
    Ok(frame)
}
