use l2_discovery::NetworkAddress;
use l2_workbench::{
    reconstruction::{Coverage, Endpoint, Stream},
    tcp_range::{Span, SpanStatus as Ss},
};

#[test]
fn sparse_runs() {
    let mut spans = Vec::with_capacity(4097);
    spans.push(span(0, Ss::Observed, Some(vec![0xaa]), false));
    spans.extend((1..4097).map(|off| {
        span(
            off,
            if off % 2 == 0 { Ss::Gap } else { Ss::Conflict },
            None,
            false,
        )
    }));
    let built = stream(spans);
    let runs = built.runs();
    assert_eq!(
        (runs.len(), runs.first().map(|r| (r.offset, r.bytes))),
        (1, Some((0, [0xaa].as_slice())))
    );
    assert!(runs.capacity() <= 8);
}

#[test]
fn run_filters() {
    let stream = stream(vec![
        span(0, Ss::Observed, Some(vec![1]), false),
        span(1, Ss::Observed, Some(vec![2]), true),
        span(2, Ss::Observed, None, false),
        span(3, Ss::Gap, Some(vec![3]), false),
        span(4, Ss::Conflict, Some(vec![4]), false),
        span(5, Ss::Omitted, Some(vec![5]), false),
        span(6, Ss::Observed, Some(vec![6, 7]), false),
    ]);
    assert_eq!(
        stream
            .runs()
            .iter()
            .map(|r| (r.offset, r.bytes))
            .collect::<Vec<_>>(),
        [(0, [1].as_slice()), (6, [6, 7].as_slice())]
    );
}

fn span(offset: usize, status: Ss, bytes: Option<Vec<u8>>, omitted_observation: bool) -> Span {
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
        source: Endpoint {
            address: NetworkAddress::Ipv4([192, 0, 2, 1]),
            port: 1000,
        },
        destination: Endpoint {
            address: NetworkAddress::Ipv4([192, 0, 2, 2]),
            port: 2000,
        },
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
