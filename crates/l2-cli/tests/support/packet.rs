//! Shared Ethernet/IPv4/TCP test packet and checksum builders

use std::error::Error;

/// Compute the RFC 1071 one's-complement Internet checksum
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let sum = bytes.iter().enumerate().fold(0_u16, |sum, (index, byte)| {
        let word = u16::from(*byte) << if index % 2 == 0 { 8 } else { 0 };
        let (sum, carry) = sum.overflowing_add(word);
        sum.wrapping_add(u16::from(carry))
    });
    !sum
}

/// Populate IPv4 and TCP checksums in a 14-byte Ethernet + 20-byte IPv4 + TCP frame
pub fn add_ipv4_tcp_checksums(frame: &mut [u8]) -> Result<(), Box<dyn Error>> {
    let ip_checksum = internet_checksum(frame.get(14..34).ok_or("missing fixture IPv4 header")?);
    frame
        .get_mut(24..26)
        .ok_or("missing fixture IPv4 checksum")?
        .copy_from_slice(&ip_checksum.to_be_bytes());
    let tcp = frame.get(34..).ok_or("missing fixture TCP segment")?;
    let mut pseudo = frame
        .get(26..34)
        .ok_or("missing fixture IP addresses")?
        .to_vec();
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&u16::try_from(tcp.len())?.to_be_bytes());
    pseudo.extend_from_slice(tcp);
    let tcp_checksum = internet_checksum(&pseudo);
    frame
        .get_mut(50..52)
        .ok_or("missing fixture TCP checksum")?
        .copy_from_slice(&tcp_checksum.to_be_bytes());
    Ok(())
}

/// Build a 34-byte Ethernet + minimal IPv4 header frame
pub fn ipv4_header_frame(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
    frame.extend_from_slice(&20_u16.to_be_bytes());
    frame.extend_from_slice(&1_u16.to_be_bytes());
    frame.extend_from_slice(&0_u16.to_be_bytes());
    frame.extend_from_slice(&[64, 17, 0, 0]);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&destination);
    frame
}

/// Build an Ethernet + IPv4 + TCP frame between two test endpoints
pub fn tcp_frame_on_connection(
    client_port: u16,
    server_port: u16,
    reverse: bool,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let ip_length = 40 + payload.len();
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
    frame.extend_from_slice(&u16::try_from(ip_length)?.to_be_bytes());
    frame.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
    let (src_ip, dst_ip, src_port, dst_port) = if reverse {
        ([192, 0, 2, 20], [192, 0, 2, 10], server_port, client_port)
    } else {
        ([192, 0, 2, 10], [192, 0, 2, 20], client_port, server_port)
    };
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(&acknowledgement.to_be_bytes());
    frame.extend_from_slice(&[0x50, flags, 0x10, 0x00, 0, 0, 0, 0]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Build a classic Ethernet PCAP containing the given frames with sequential microsecond timestamps
pub fn pcap_from_frames(frames: &[Vec<u8>]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = crate::pcap_support::empty_pcap();
    for (index, frame) in frames.iter().enumerate() {
        crate::pcap_support::append_pcap_record(&mut bytes, 1, u32::try_from(index)?, frame)?;
    }
    Ok(bytes)
}
