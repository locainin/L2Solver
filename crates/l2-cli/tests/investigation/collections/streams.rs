//! Contiguous directional streams used by mail and transfer fixtures

use l2_discovery::NetworkAddress;
use l2_workbench::{
    reconstruction::{Coverage, Endpoint, Origin, Stream},
    tcp_range::{Span, SpanStatus},
};

pub(super) fn endpoint(host: u8, port: u16) -> Endpoint {
    Endpoint {
        address: NetworkAddress::Ipv4([192, 0, 2, host]),
        port,
    }
}

pub(super) fn stream(src: Endpoint, dst: Endpoint, packet: u32, body: &[u8]) -> Stream {
    Stream {
        source: src,
        destination: dst,
        start_sequence: 100,
        start_known: true,
        end_observed: true,
        sequence_ambiguous: false,
        outside_segments: 0,
        packets: vec![packet],
        fragment_candidates: vec![],
        origins: vec![Origin {
            packet,
            frame_offset: 54,
            offset: 0,
            length: body.len(),
        }],
        coverage: Some(Coverage {
            length: body.len(),
            observed_bytes: body.len(),
            missing_bytes: 0,
            conflicting_bytes: 0,
            omitted_bytes: 0,
            omitted_observations: 0,
            spans: vec![Span {
                offset: 0,
                length: body.len(),
                status: SpanStatus::Observed,
                omitted_observation: false,
                bytes: Some(body.to_vec()),
            }],
        }),
    }
}
