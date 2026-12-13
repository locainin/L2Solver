use super::common::{AP, STATION};

fn len_byte(length: usize) -> u8 {
    u8::try_from(length).unwrap_or(0)
}

pub fn rsn_profile(
    capabilities: u16,
    group: u8,
    pairwise: &[u8],
    akms: &[u8],
    pmkid: Option<u8>,
) -> Vec<u8> {
    let mut body = Vec::from(1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, group]);
    body.extend_from_slice(&u16::try_from(pairwise.len()).unwrap_or(0).to_le_bytes());
    for &cipher in pairwise {
        body.extend_from_slice(&[0x00, 0x0f, 0xac, cipher]);
    }
    body.extend_from_slice(&u16::try_from(akms.len()).unwrap_or(0).to_le_bytes());
    for &akm in akms {
        body.extend_from_slice(&[0x00, 0x0f, 0xac, akm]);
    }
    body.extend_from_slice(&capabilities.to_le_bytes());
    if let Some(value) = pmkid {
        body.extend_from_slice(&1_u16.to_le_bytes());
        body.extend_from_slice(&[value; 16]);
    }
    let mut ie = vec![48, len_byte(body.len())];
    ie.extend_from_slice(&body);
    ie
}

pub fn rsn_transition() -> Vec<u8> {
    rsn_profile(0x00c0, 4, &[4], &[2, 8], None)
}

pub fn rsn_psk(capabilities: u16, tkip: bool) -> Vec<u8> {
    let c = if tkip { 2 } else { 4 };
    rsn_profile(capabilities, c, &[c], &[2], None)
}

pub fn rsn_sae_only(capabilities: u16) -> Vec<u8> {
    rsn_profile(capabilities, 4, &[4], &[8], None)
}

pub fn wpa() -> Vec<u8> {
    let body = [
        0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 4, 1, 0, 0x00, 0x50, 0xf2, 4, 1, 0, 0x00,
        0x50, 0xf2, 2,
    ];
    let mut ie = vec![221, len_byte(body.len())];
    ie.extend_from_slice(&body);
    ie
}

pub fn frame_header(fc: u16, a1: [u8; 6], a2: [u8; 6], a3: [u8; 6], body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::from(fc.to_le_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&a1);
    frame.extend_from_slice(&a2);
    frame.extend_from_slice(&a3);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(body);
    frame
}

pub fn mgmt_frame(
    subtype: u16,
    receiver: [u8; 6],
    transmitter: [u8; 6],
    bssid: [u8; 6],
    body: &[u8],
) -> Vec<u8> {
    frame_header(subtype << 4, receiver, transmitter, bssid, body)
}

pub fn beacon_frame(
    bssid: [u8; 6],
    ssid: &[u8],
    capability: u16,
    channel: Option<u8>,
    elements: &[u8],
) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0, 0, 0, 0, 0, 100, 0];
    body.extend_from_slice(&capability.to_le_bytes());
    body.extend_from_slice(&[0, len_byte(ssid.len())]);
    body.extend_from_slice(ssid);
    if let Some(ch) = channel {
        body.extend_from_slice(&[3, 1, ch]);
    }
    body.extend_from_slice(elements);
    mgmt_frame(8, [0xff; 6], bssid, bssid, &body)
}

pub fn beacon_with_ssid(ssid: &[u8]) -> Vec<u8> {
    let elements = [vec![221, 4, 0x00, 0x50, 0xf2, 4], rsn_transition()].concat();
    beacon_frame(AP, ssid, 0x0010, Some(6), &elements)
}

pub fn beacon() -> Vec<u8> {
    beacon_with_ssid(b"Corp")
}

pub fn radiotap(frame: &[u8]) -> Vec<u8> {
    radiotap_at(frame, 2_437)
}

pub fn radiotap_at(frame: &[u8], frequency: u16) -> Vec<u8> {
    let mut bytes = vec![0_u8, 0, 13, 0, 0x28, 0, 0, 0];
    bytes.extend_from_slice(&frequency.to_le_bytes());
    bytes.extend_from_slice(&0x00a0_u16.to_le_bytes());
    bytes.extend_from_slice(&(-40_i8).to_ne_bytes());
    bytes.extend_from_slice(frame);
    bytes
}

pub fn radiotap_with_flags(frame: &[u8], flags: u8) -> Vec<u8> {
    let mut bytes = vec![0_u8, 0, 15, 0, 0x2a, 0, 0, 0, flags, 0];
    bytes.extend_from_slice(&2_437_u16.to_le_bytes());
    bytes.extend_from_slice(&0x00a0_u16.to_le_bytes());
    bytes.extend_from_slice(&(-40_i8).to_ne_bytes());
    bytes.extend_from_slice(frame);
    bytes
}

pub fn association() -> Vec<u8> {
    mgmt_frame(0, AP, STATION, AP, &[0x10, 0, 1, 0])
}
