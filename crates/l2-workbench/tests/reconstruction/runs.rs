use l2_discovery::NetworkAddress;
use l2_workbench::{
    reconstruction::{Coverage, Endpoint, Stream},
    tcp_range::{Span, SpanStatus},
};

#[test]
fn sparse_runs() {
    let mut spans = Vec::with_capacity(4097);
    spans.push(span(0, SpanStatus::Observed, Some(vec![0xaa]), false));
    spans.extend((1..4097).map(|offset| {
        let status = if offset % 2 == 0 {
            SpanStatus::Gap
        } else {
            SpanStatus::Conflict
        };
        span(offset, status, None, false)
    }));
    let stream = stream(spans);

    let runs = stream.runs();

    assert_eq!(runs.len(), 1);
    assert_eq!(
        runs.first().map(|run| (run.offset, run.bytes)),
        Some((0, [0xaa].as_slice()))
    );
    assert!(runs.capacity() <= 8);
}

#[test]
fn run_filters() {
    let stream = stream(vec![
        span(0, SpanStatus::Observed, Some(vec![1]), false),
        span(1, SpanStatus::Observed, Some(vec![2]), true),
        span(2, SpanStatus::Observed, None, false),
        span(3, SpanStatus::Gap, Some(vec![3]), false),
        span(4, SpanStatus::Conflict, Some(vec![4]), false),
        span(5, SpanStatus::Omitted, Some(vec![5]), false),
        span(6, SpanStatus::Observed, Some(vec![6, 7]), false),
    ]);

    let runs = stream.runs();

    assert_eq!(
        runs.iter()
            .map(|run| (run.offset, run.bytes))
            .collect::<Vec<_>>(),
        [(0, [1].as_slice()), (6, [6, 7].as_slice())]
    );
}

fn span(
    offset: usize,
    status: SpanStatus,
    bytes: Option<Vec<u8>>,
    omitted_observation: bool,
) -> Span {
    Span {
        offset,
        length: bytes.as_ref().map_or(1, Vec::len),
        status,
        omitted_observation,
        bytes,
    }
}

const fn stream(spans: Vec<Span>) -> Stream {
    Stream {
        source: endpoint([192, 0, 2, 1], 1000),
        destination: endpoint([192, 0, 2, 2], 2000),
        start_sequence: 0,
        start_known: true,
        end_observed: true,
        sequence_ambiguous: false,
        outside_segments: 0,
        coverage: Some(Coverage {
            length: spans.len(),
            observed_bytes: 0,
            missing_bytes: 0,
            conflicting_bytes: 0,
            omitted_bytes: 0,
            omitted_observations: 0,
            spans,
        }),
        origins: Vec::new(),
        packets: Vec::new(),
        fragment_candidates: Vec::new(),
    }
}

const fn endpoint(address: [u8; 4], port: u16) -> Endpoint {
    Endpoint {
        address: NetworkAddress::Ipv4(address),
        port,
    }
}
