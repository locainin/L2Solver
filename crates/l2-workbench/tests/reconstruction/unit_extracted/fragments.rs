use super::*;
use crate::tcp_range::SpanStatus;

fn test_piece(
    key: Key,
    packet: u32,
    offset: usize,
    more: bool,
    declared_length: usize,
    captured_complete: bool,
    bytes: &[u8],
) -> Piece {
    Piece {
        key,
        protocol: 17,
        offset,
        more,
        declared_length,
        captured_complete,
        bytes: bytes.to_vec(),
        origin: Origin {
            packet,
            frame_offset: 34,
            offset,
            length: bytes.len(),
        },
        header_length: 20,
    }
}

#[test]
fn truncated_fragment_marks_uncaptured_bytes_unavailable() -> Result<(), ReconstructionError> {
    let key = Key {
        scope: ForensicScope {
            section: 0,
            interface: 0,
            vlan_ids: Vec::new(),
            vlan_aux: None,
            cooked_ifindex: None,
        },
        family: IpFamily::V4,
        source: NetworkAddress::Ipv4([192, 0, 2, 1]),
        destination: NetworkAddress::Ipv4([192, 0, 2, 2]),
        identification: 42,
        ipv4_protocol: Some(17),
    };
    let pieces = [
        test_piece(key.clone(), 1, 0, true, 16, false, b"01234567"),
        test_piece(key.clone(), 2, 8, false, 8, true, b"89abcdef"),
    ];
    let mut budget = SequenceBudget {
        remaining: 64,
        omitted: 0,
        unmeasured_omitted_ranges: 0,
        omitted_tcp_bytes: 0,
        omitted_tcp_observations: 0,
        omitted_fragment_bytes: 0,
        omitted_fragment_observations: 0,
        range_observations: 64,
        range_retained_bytes: 1024,
        memory: None,
        memory_before: 0,
    };
    let (datagram, transport) = resolve(key, &pieces, &mut budget)?;
    assert!(transport.is_none());
    assert!(!datagram.complete);
    let cov = datagram
        .coverage
        .ok_or(ReconstructionError("expected coverage"))?;
    assert_eq!(
        (
            cov.observed_bytes,
            cov.omitted_bytes,
            cov.omitted_observations
        ),
        (16, 8, 1)
    );
    assert!(!cov.unique());
    assert_eq!(cov.spans.len(), 2);
    let first = cov
        .spans
        .first()
        .ok_or(ReconstructionError("missing first"))?;
    assert_eq!(
        (
            first.offset,
            first.length,
            first.status,
            first.omitted_observation
        ),
        (0, 8, SpanStatus::Observed, false)
    );
    let second = cov
        .spans
        .get(1)
        .ok_or(ReconstructionError("missing second"))?;
    assert_eq!(
        (
            second.offset,
            second.length,
            second.status,
            second.omitted_observation
        ),
        (8, 8, SpanStatus::Observed, true)
    );
    Ok(())
}
