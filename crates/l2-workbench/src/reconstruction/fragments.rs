use super::{
    Coverage, Datagram, Endpoint, Origin, RangeKind, ReconstructionError, SequenceBudget, Transport,
};
use crate::tcp_range::Segment;
use l2_audit::ForensicScope;
use l2_discovery::{FragmentPacket, IpFamily, NetworkAddress, fragment_transport};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    scope: ForensicScope,
    family: IpFamily,
    source: NetworkAddress,
    destination: NetworkAddress,
    identification: u32,
    ipv4_protocol: Option<u8>,
}

pub(super) struct Piece {
    key: Key,
    protocol: u8,
    offset: usize,
    more: bool,
    declared_length: usize,
    captured_complete: bool,
    bytes: Vec<u8>,
    origin: Origin,
    header_length: usize,
}

impl Piece {
    pub(super) fn new(
        scope: ForensicScope,
        packet: u32,
        link_header_length: usize,
        fragment: FragmentPacket<'_>,
    ) -> Self {
        Self {
            key: Key {
                scope,
                family: fragment.family,
                source: fragment.source,
                destination: fragment.destination,
                identification: fragment.identification,
                ipv4_protocol: (fragment.family == IpFamily::V4).then_some(fragment.protocol),
            },
            protocol: fragment.protocol,
            offset: fragment.offset,
            more: fragment.more,
            declared_length: fragment.declared_payload_length,
            captured_complete: fragment.captured_complete,
            bytes: fragment.payload.to_vec(),
            header_length: fragment.payload_offset,
            origin: Origin {
                packet,
                frame_offset: link_header_length + fragment.payload_offset,
                offset: fragment.offset,
                length: fragment.payload.len(),
            },
        }
    }
}

pub(super) fn finish(
    pieces: Vec<Piece>,
    maximum: usize,
    budget: &mut SequenceBudget,
) -> Result<(Vec<Datagram>, Vec<Transport>, usize), ReconstructionError> {
    let mut groups: BTreeMap<Key, Vec<Piece>> = BTreeMap::new();
    let mut omitted = 0;
    for piece in pieces {
        if !groups.contains_key(&piece.key) && groups.len() == maximum {
            omitted += 1;
        } else {
            groups.entry(piece.key.clone()).or_default().push(piece);
        }
    }
    let mut datagrams = Vec::new();
    let mut transports = Vec::new();
    for (key, pieces) in groups {
        let (datagram, mut transport) = resolve(key, &pieces, budget)?;
        if let Some(transport) = &mut transport {
            transport.fragment_candidate = Some(datagrams.len());
        }
        datagrams.push(datagram);
        transports.extend(transport);
    }
    Ok((datagrams, transports, omitted))
}

fn resolve(
    key: Key,
    pieces: &[Piece],
    budget: &mut SequenceBudget,
) -> Result<(Datagram, Option<Transport>), ReconstructionError> {
    let protocols: BTreeSet<_> = pieces.iter().map(|piece| piece.protocol).collect();
    let final_lengths: BTreeSet<_> = pieces
        .iter()
        .filter(|piece| !piece.more)
        .map(|piece| piece.offset + piece.declared_length)
        .collect();
    let extent = pieces
        .iter()
        .map(|piece| piece.offset + piece.declared_length)
        .max()
        .unwrap_or(0);
    let length = final_lengths.first().copied().unwrap_or(extent).min(65_535);
    let metadata_consistent = protocols.len() == 1
        && final_lengths.len() <= 1
        && extent <= 65_535
        && pieces.iter().all(|piece| {
            piece.captured_complete
                && (!piece.more
                    || (piece.declared_length != 0 && piece.declared_length.is_multiple_of(8)))
                && piece.offset + piece.declared_length <= length
                && (key.family != IpFamily::V4
                    || piece.offset != 0
                    || length <= 65_535 - piece.header_length)
        });
    let origins: Vec<_> = pieces.iter().map(|piece| piece.origin.clone()).collect();
    let input_bytes = pieces.iter().map(|piece| piece.bytes.len()).sum();
    let coverage = if length == 0
        || !budget.reserve(length, RangeKind::Fragment, input_bytes, pieces.len())?
    {
        None
    } else {
        let coverage = coverage(pieces, length, budget)?;
        Some(budget.retain_coverage(coverage, RangeKind::Fragment)?)
    };
    let complete = metadata_consistent
        && final_lengths.len() == 1
        && coverage.as_ref().is_some_and(Coverage::unique);
    let transport = if complete {
        recover(&key, &protocols, &origins, coverage.as_ref())
    } else {
        None
    };
    Ok((
        Datagram {
            scope: key.scope,
            family: key.family,
            source: key.source,
            destination: key.destination,
            identification: key.identification,
            protocols: protocols.into_iter().collect(),
            final_lengths: final_lengths.into_iter().collect(),
            complete,
            identity_ambiguous: true,
            metadata_consistent,
            coverage,
            origins,
        },
        transport,
    ))
}

fn coverage(
    pieces: &[Piece],
    length: usize,
    budget: &SequenceBudget,
) -> Result<Coverage, ReconstructionError> {
    let mut range = budget.range(0, length, pieces.len(), RangeKind::Fragment)?;
    for piece in pieces {
        range
            .observe(Segment {
                packet_index: piece.origin.packet,
                payload_frame_offset: piece.origin.frame_offset,
                sequence: u32::try_from(piece.offset)
                    .map_err(|_| ReconstructionError("fragment offset exceeds sequence range"))?,
                flags: 0,
                payload: &piece.bytes,
            })
            .map_err(|_| ReconstructionError("invalid fragment source range"))?;
        if !piece.captured_complete {
            let missing = piece.declared_length.saturating_sub(piece.bytes.len());
            if missing != 0 {
                // Truncated bytes could conflict with an overlapping fragment
                let missing_start = piece
                    .offset
                    .checked_add(piece.bytes.len())
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or(ReconstructionError(
                        "fragment captured payload exceeds sequence range",
                    ))?;
                range.mark_unavailable(missing_start, missing);
            }
        }
    }
    Ok(Coverage::from_range(range.finish()))
}

fn recover(
    key: &Key,
    protocols: &BTreeSet<u8>,
    origins: &[Origin],
    coverage: Option<&Coverage>,
) -> Option<Transport> {
    // Unique values establish a candidate byte string, never a receiver reassembly policy
    let [span] = coverage?.spans.as_slice() else {
        return None;
    };
    let transport = fragment_transport(key.family, *protocols.first()?, span.bytes.as_deref()?)?;
    Some(Transport {
        scope: key.scope.clone(),
        source: Endpoint {
            address: key.source,
            port: transport.ports.0,
        },
        destination: Endpoint {
            address: key.destination,
            port: transport.ports.1,
        },
        packet: origins.iter().map(|origin| origin.packet).max()?,
        header: transport.header,
        bytes: transport.payload.to_vec(),
        missing_bytes: 0,
        origins: clip_origins(origins, transport.payload_offset, transport.payload.len()),
        trailing_bytes: transport.trailing_bytes.to_vec(),
        trailing_origins: clip_origins(
            origins,
            transport.payload_offset + transport.payload.len(),
            transport.trailing_bytes.len(),
        ),
        fragment_candidate: None,
    })
}

/// Preserve every supporting range, including duplicate identical observations
fn clip_origins(origins: &[Origin], start: usize, length: usize) -> Vec<Origin> {
    let end = start + length;
    origins
        .iter()
        .filter_map(|origin| {
            let first = origin.offset.max(start);
            let last = (origin.offset + origin.length).min(end);
            (first < last).then(|| Origin {
                packet: origin.packet,
                frame_offset: origin.frame_offset + first - origin.offset,
                offset: first - start,
                length: last - first,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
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
}
