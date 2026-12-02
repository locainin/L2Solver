use l2_audit::ForensicScope;
use l2_capture::CapturedFrame;
use l2_discovery::NetworkAddress;
use l2_workbench::{
    reconstruction::{Coverage, Origin, ReconstructionReport},
    tcp_range::SpanStatus,
};

const IP_PAYLOAD_OFFSET: usize = 34;
const TCP_PAYLOAD_OFFSET: usize = 54;

pub fn check_report(report: &ReconstructionReport, frames: &[CapturedFrame], payload: &[u8]) {
    check_fixture_shape(report, frames, payload);
    check_expected_origins(report);
    check_materialized_origins(report, frames);
}

fn check_fixture_shape(report: &ReconstructionReport, frames: &[CapturedFrame], payload: &[u8]) {
    assert_eq!(report.frames, 4);
    assert_eq!(report.omitted_frames, 0);
    check_udp_fixture(report, frames, payload);
    check_tcp_fixture(report, frames, payload);
}

fn check_udp_fixture(report: &ReconstructionReport, frames: &[CapturedFrame], payload: &[u8]) {
    // The fixture contains one complete fragmented datagram
    assert_eq!(report.datagrams.len(), 1, "missing fragmented datagram");
    assert!(report.datagrams.iter().all(|item| item.complete));
    let first_fragment = frames.first().expect("generated first fragment must exist");
    let udp_header = first_fragment
        .bytes()
        .get(IP_PAYLOAD_OFFSET..IP_PAYLOAD_OFFSET + 8)
        .expect("generated first fragment must contain the UDP header");
    let mut expected_datagram = udp_header.to_vec();
    expected_datagram.extend_from_slice(payload);
    let datagram = report
        .datagrams
        .first()
        .expect("datagram count was checked");
    let (udp_source_address, udp_source_port) = ipv4_endpoint(first_fragment, 26, 34);
    let (udp_destination_address, udp_destination_port) = ipv4_endpoint(first_fragment, 30, 36);
    assert_scope(&datagram.scope, first_fragment);
    assert_eq!(datagram.source, udp_source_address);
    assert_eq!(datagram.destination, udp_destination_address);
    assert_eq!(
        datagram.coverage.as_ref().and_then(coverage_bytes),
        Some(expected_datagram),
        "changed fragmented datagram"
    );
    let message = report
        .udp
        .first()
        .expect("missing reconstructed UDP message");
    assert_eq!(report.udp.len(), 1, "unexpected reconstructed UDP message");
    assert_eq!(message.bytes, payload);
    assert_eq!(message.packet, 2, "UDP payload attributed to wrong packet");
    assert_eq!(message.fragment_candidate, Some(0));
    assert_scope(&message.scope, first_fragment);
    assert_eq!(message.source.address, udp_source_address);
    assert_eq!(message.source.port, udp_source_port);
    assert_eq!(message.destination.address, udp_destination_address);
    assert_eq!(message.destination.port, udp_destination_port);
}

fn check_tcp_fixture(report: &ReconstructionReport, frames: &[CapturedFrame], payload: &[u8]) {
    assert_eq!(
        report.sessions.len(),
        1,
        "missing reconstructed TCP session"
    );
    let direction = report
        .sessions
        .iter()
        .flat_map(|session| &session.directions)
        .find(|direction| {
            !direction.origins.is_empty()
                && direction
                    .runs()
                    .iter()
                    .any(|run| run.offset == 0 && run.bytes == payload)
        })
        .expect("missing or changed reconstructed TCP payload");
    let tcp_frame = frames
        .get(3)
        .expect("generated fixture must contain the TCP payload frame");
    let session = report.sessions.first().expect("session count was checked");
    assert_scope(&session.scope, tcp_frame);
    let (source_address, source_port) = ipv4_endpoint(tcp_frame, 26, 34);
    let (destination_address, destination_port) = ipv4_endpoint(tcp_frame, 30, 36);
    assert_eq!(direction.source.address, source_address);
    assert_eq!(direction.source.port, source_port);
    assert_eq!(direction.destination.address, destination_address);
    assert_eq!(direction.destination.port, destination_port);
}

fn assert_scope(scope: &ForensicScope, frame: &CapturedFrame) {
    let interface = frame.metadata().interface();
    assert_eq!(scope.section, interface.section);
    assert_eq!(scope.interface, interface.index);
    assert_eq!(scope.vlan_ids.as_slice(), &[]);
    assert_eq!(scope.vlan_aux, None);
    assert_eq!(scope.cooked_ifindex, None);
}

fn ipv4_endpoint(
    frame: &CapturedFrame,
    address_offset: usize,
    port_offset: usize,
) -> (NetworkAddress, u16) {
    let address = frame
        .bytes()
        .get(address_offset..address_offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .expect("generated frame must contain an IPv4 endpoint");
    let port = frame
        .bytes()
        .get(port_offset..port_offset + 2)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_be_bytes)
        .expect("generated frame must contain a transport port");
    (NetworkAddress::Ipv4(address), port)
}

fn check_expected_origins(report: &ReconstructionReport) {
    assert!(report.datagrams.iter().all(|item| {
        item.origins.iter().all(|origin| {
            if origin.offset < 8 {
                origin.packet == 1
                    && origin.frame_offset == IP_PAYLOAD_OFFSET + origin.offset
                    && origin.offset + origin.length <= 8
            } else {
                origin.packet == 2 && origin.frame_offset == IP_PAYLOAD_OFFSET + origin.offset - 8
            }
        })
    }));
    assert!(report.udp.iter().all(|message| {
        !message.origins.is_empty()
            && message.origins.iter().all(|origin| {
                origin.packet == 2 && origin.frame_offset == IP_PAYLOAD_OFFSET + origin.offset
            })
    }));
    assert!(report.sessions.iter().all(|session| {
        session.directions.iter().all(|direction| {
            direction
                .origins
                .iter()
                .filter(|origin| origin.length != 0)
                .all(|origin| {
                    origin.packet == 4 && origin.frame_offset == TCP_PAYLOAD_OFFSET + origin.offset
                })
        })
    }));
}

fn check_materialized_origins(report: &ReconstructionReport, frames: &[CapturedFrame]) {
    // Every retained origin must reproduce the exact reconstructed bytes
    assert!(report.datagrams.iter().all(|item| {
        item.coverage.as_ref().is_some_and(|coverage| {
            coverage_bytes(coverage)
                .is_some_and(|bytes| origins_match(&bytes, &item.origins, frames))
        })
    }));
    assert!(
        report
            .udp
            .iter()
            .all(|message| { origins_match(&message.bytes, &message.origins, frames) })
    );
    assert!(report.sessions.iter().all(|session| {
        session.directions.iter().all(|direction| {
            direction.coverage.as_ref().map_or_else(
                || direction.origins.iter().all(|origin| origin.length == 0),
                |coverage| {
                    coverage_bytes(coverage)
                        .is_some_and(|bytes| origins_match(&bytes, &direction.origins, frames))
                },
            )
        })
    }));
}

fn coverage_bytes(coverage: &Coverage) -> Option<Vec<u8>> {
    if !coverage.unique() || coverage.observed_bytes != coverage.length {
        return None;
    }
    let mut output = vec![0_u8; coverage.length];
    let mut covered = vec![false; coverage.length];
    for span in &coverage.spans {
        if span.status != SpanStatus::Observed || span.omitted_observation {
            return None;
        }
        let bytes = span.bytes.as_deref()?;
        if bytes.len() != span.length {
            return None;
        }
        let end = span.offset.checked_add(span.length)?;
        output.get_mut(span.offset..end)?.copy_from_slice(bytes);
        covered.get_mut(span.offset..end)?.fill(true);
    }
    covered.iter().all(|value| *value).then_some(output)
}

fn origins_match(output: &[u8], origins: &[Origin], frames: &[CapturedFrame]) -> bool {
    let mut covered = vec![false; output.len()];
    for origin in origins {
        let Some(index) = origin
            .packet
            .checked_sub(1)
            .and_then(|value| usize::try_from(value).ok())
        else {
            return false;
        };
        let Some(frame_end) = origin.frame_offset.checked_add(origin.length) else {
            return false;
        };
        let Some(output_end) = origin.offset.checked_add(origin.length) else {
            return false;
        };
        let Some(source) = frames
            .get(index)
            .and_then(|frame| frame.bytes().get(origin.frame_offset..frame_end))
        else {
            return false;
        };
        let Some(reconstructed) = output.get(origin.offset..output_end) else {
            return false;
        };
        if source != reconstructed {
            return false;
        }
        let Some(range) = covered.get_mut(origin.offset..output_end) else {
            return false;
        };
        range.fill(true);
    }
    covered.iter().all(|value| *value)
}
