use super::{
    Coverage, Endpoint, Origin, RangeKind, ReconstructionError, SequenceBudget, Stream, Transport,
};
use crate::tcp_range::{MAX_RANGE_BYTES, Segment};
use l2_discovery::TransportHeader;
use std::collections::BTreeSet;

struct Bounds {
    start: u32,
    start_known: bool,
    ambiguous: bool,
    extent: usize,
    fin_ends: Vec<usize>,
    outside: usize,
    origins: Vec<Origin>,
}

pub(super) fn finish(
    source: Endpoint,
    destination: Endpoint,
    packets: &[Transport],
    budget: &mut SequenceBudget,
) -> Result<Stream, ReconstructionError> {
    let mut bounds = bounds(packets)?;
    let end_observed = bounds.fin_ends.len() == 1
        && bounds
            .fin_ends
            .first()
            .is_some_and(|end| *end == bounds.extent);
    bounds.ambiguous |= bounds.fin_ends.len() > 1
        || bounds
            .fin_ends
            .first()
            .is_some_and(|end| *end < bounds.extent);
    let coverage = if bounds.extent == 0 {
        None
    } else if budget.reserve(
        bounds.extent,
        RangeKind::Tcp,
        packets.iter().map(|packet| packet.bytes.len()).sum(),
        packets.len(),
    )? {
        let coverage = coverage(packets, bounds.start, bounds.extent, budget)?;
        Some(budget.retain_coverage(coverage, RangeKind::Tcp)?)
    } else {
        bounds.ambiguous = true;
        None
    };
    Ok(Stream {
        source,
        destination,
        start_sequence: bounds.start,
        start_known: bounds.start_known,
        end_observed,
        sequence_ambiguous: bounds.ambiguous,
        outside_segments: bounds.outside,
        coverage,
        origins: bounds.origins,
        packets: packets.iter().map(|packet| packet.packet).collect(),
        fragment_candidates: packets
            .iter()
            .filter_map(|packet| packet.fragment_candidate)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    })
}

fn bounds(packets: &[Transport]) -> Result<Bounds, ReconstructionError> {
    let syns: Vec<_> = packets
        .iter()
        .filter_map(|packet| match packet.header {
            TransportHeader::Tcp {
                sequence, flags, ..
            } if flags & 7 == 2 => Some(sequence.wrapping_add(1)),
            _ => None,
        })
        .collect();
    let start_known = !syns.is_empty();
    let mut start = syns
        .first()
        .copied()
        .or_else(|| {
            packets
                .iter()
                .find(|packet| has_sequence_extent(packet))
                .and_then(data_sequence)
        })
        .unwrap_or(0);
    if !start_known {
        for packet in packets.iter().filter(|packet| has_sequence_extent(packet)) {
            if let Some(sequence) = data_sequence(packet)
                && start.wrapping_sub(sequence) < 0x8000_0000
            {
                start = sequence;
            }
        }
    }
    let mut bounds = Bounds {
        start,
        start_known,
        ambiguous: syns.iter().any(|syn| *syn != start),
        extent: 0,
        fin_ends: Vec::new(),
        outside: 0,
        origins: Vec::new(),
    };
    for packet in packets {
        let TransportHeader::Tcp { flags, .. } = packet.header else {
            continue;
        };
        let Some(offset) = offset(packet, start)? else {
            if has_sequence_extent(packet) {
                bounds.outside += 1;
                bounds.ambiguous = true;
            }
            continue;
        };
        // Bare acknowledgements do not declare a payload byte interval
        let declared_length = packet.declared_payload_len();
        if declared_length != 0 || flags & 1 != 0 {
            bounds.extent = bounds.extent.max(offset + declared_length);
        }
        if flags & 1 != 0 {
            bounds.fin_ends.push(offset + declared_length);
        }
        bounds
            .origins
            .extend(packet.origins.iter().cloned().map(|mut origin| {
                origin.offset += offset;
                origin
            }));
    }
    bounds.fin_ends.sort_unstable();
    bounds.fin_ends.dedup();
    Ok(bounds)
}

const fn has_sequence_extent(packet: &Transport) -> bool {
    !packet.bytes.is_empty()
        || packet.missing_bytes != 0
        || matches!(packet.header, TransportHeader::Tcp { flags, .. } if flags & 1 != 0)
}

const fn data_sequence(packet: &Transport) -> Option<u32> {
    match packet.header {
        TransportHeader::Tcp {
            sequence, flags, ..
        } => Some(sequence.wrapping_add((flags & 2 != 0) as u32)),
        TransportHeader::Udp => None,
    }
}

fn offset(packet: &Transport, start: u32) -> Result<Option<usize>, ReconstructionError> {
    let sequence = data_sequence(packet).ok_or(ReconstructionError("TCP stream received UDP"))?;
    let offset = usize::try_from(sequence.wrapping_sub(start))
        .map_err(|_| ReconstructionError("sequence offset is not representable"))?;
    Ok((offset <= MAX_RANGE_BYTES
        && packet.declared_payload_len() <= MAX_RANGE_BYTES.saturating_sub(offset))
    .then_some(offset))
}

fn coverage(
    packets: &[Transport],
    start: u32,
    extent: usize,
    budget: &SequenceBudget,
) -> Result<Coverage, ReconstructionError> {
    let mut range = budget.range(start, extent, packets.len(), RangeKind::Tcp)?;
    for packet in packets {
        if offset(packet, start)?.is_none() {
            continue;
        }
        if let TransportHeader::Tcp {
            sequence, flags, ..
        } = packet.header
        {
            // Fragmented segments keep their original frame ranges in the separate origin map
            range
                .observe(Segment {
                    packet_index: packet.packet,
                    payload_frame_offset: 0,
                    sequence,
                    flags,
                    payload: &packet.bytes,
                })
                .map_err(|_| ReconstructionError("invalid TCP observation range"))?;
            if packet.missing_bytes != 0 {
                // A later retransmission cannot establish what the missing bytes contained
                let missing_start = sequence
                    .wrapping_add(u32::from(flags & 2 != 0))
                    .wrapping_add(u32::try_from(packet.bytes.len()).map_err(|_| {
                        ReconstructionError("TCP captured payload exceeds sequence range")
                    })?);
                range.mark_unavailable(missing_start, packet.missing_bytes);
            }
        }
    }
    Ok(Coverage::from_range(range.finish()))
}

#[cfg(test)]
mod tests {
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
}
