use super::*;
use l2_audit::ForensicScope;
use l2_discovery::NetworkAddress;

fn test_scope() -> ForensicScope {
    ForensicScope {
        section: 0,
        interface: 0,
        vlan_ids: Vec::new(),
        vlan_aux: None,
        cooked_ifindex: None,
    }
}

fn endpoint(last_octet: u8, port: u16) -> Endpoint {
    Endpoint {
        address: NetworkAddress::Ipv4([192, 0, 2, last_octet]),
        port,
    }
}

fn tcp_packet(sequence: u32, flags: u8, bytes: &[u8]) -> Transport {
    Transport {
        scope: test_scope(),
        source: endpoint(1, 12345),
        destination: endpoint(2, 443),
        packet: 1,
        header: TransportHeader::Tcp {
            sequence,
            acknowledgement: 0,
            flags,
        },
        bytes: bytes.to_vec(),
        missing_bytes: 0,
        origins: Vec::new(),
        trailing_bytes: Vec::new(),
        trailing_origins: Vec::new(),
        fragment_candidate: None,
    }
}

fn test_budget(remaining: usize) -> SequenceBudget {
    SequenceBudget {
        remaining,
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
    }
}

#[test]
fn lone_fin_seeds_start_without_fabricating_gap() -> Result<(), ReconstructionError> {
    for sequence in [10_000_000_u32, 0x0200_0000, 0x9000_0000] {
        let packets = [tcp_packet(sequence, 0x11, &[])];
        let mut budget = test_budget(64);
        let stream = finish(endpoint(1, 12345), endpoint(2, 443), &packets, &mut budget)?;
        assert_eq!(stream.start_sequence, sequence);
        assert!(!stream.start_known);
        assert!(stream.end_observed);
        assert!(!stream.sequence_ambiguous);
        assert_eq!(stream.outside_segments, 0);
        assert!(stream.coverage.is_none());
        assert_eq!(budget.remaining, 64);
        assert_eq!(budget.omitted, 0);
        assert_eq!(budget.unmeasured_omitted_ranges, 0);
        assert_eq!(budget.omitted_tcp_bytes, 0);
    }
    Ok(())
}

#[test]
fn fin_before_data_picks_earlier_data_start() -> Result<(), ReconstructionError> {
    let packets = [
        tcp_packet(1_003, 0x11, &[]),
        tcp_packet(1_000, 0x10, b"abc"),
    ];
    let mut budget = test_budget(64);
    let stream = finish(endpoint(1, 12345), endpoint(2, 443), &packets, &mut budget)?;
    assert_eq!(stream.start_sequence, 1_000);
    assert!(!stream.start_known);
    assert!(stream.end_observed);
    assert!(!stream.sequence_ambiguous);
    assert_eq!(stream.outside_segments, 0);
    assert_eq!(
        stream.coverage.as_ref().map(|cov| cov.observed_bytes),
        Some(3)
    );
    Ok(())
}
