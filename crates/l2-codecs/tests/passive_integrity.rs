//! Independently calculated checksum vectors for saved datagrams

use l2_codecs::passive::payload_checksum;

fn udp4(checksum: u16) -> Vec<u8> {
    let mut packet = vec![
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2, 0, 8,
    ];
    packet.extend(checksum.to_be_bytes());
    packet
}

#[test]
fn complete_udp_scope_is_required() {
    assert_eq!(payload_checksum(0x0800, &udp4(0)), None);
    assert_eq!(payload_checksum(0x0800, &udp4(0x7bd7)), Some(true));
    assert_eq!(payload_checksum(0x0800, &udp4(0x7bd8)), Some(false));
    let mut short = udp4(1);
    short.pop();
    assert_eq!(payload_checksum(0x0800, &short), None);
}

#[test]
fn ambiguous_destination_does_not_produce_a_checksum_verdict() {
    // A source-routed packet can carry an intermediate address in the base header
    let mut packet = vec![
        0x47, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 131, 7, 4, 192, 0, 2,
        3, 0,
    ];
    packet.extend([0, 1, 0, 2, 0, 8, 0, 1]);
    assert_eq!(payload_checksum(0x0800, &packet), None);
}

#[test]
fn ipv6_zero_checksum_is_distinct_from_an_omitted_ipv4_checksum() {
    let mut packet = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
    packet.resize(40, 0);
    packet.extend([0, 1, 0, 2, 0, 8, 0, 0]);
    assert_eq!(payload_checksum(0x86dd, &packet), Some(false));
}
