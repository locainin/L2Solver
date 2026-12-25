use super::*;
use crate::{
    application::{
        ParseReport, ParseStatus,
        ftp::{
            FtpCommand, FtpEndpoint, FtpKind,
            association::{
                FtpAssociationStatus, FtpDataDirection, FtpEndpointAddressSource,
                FtpSessionAssociationStatus,
            },
        },
    },
    evidence::Case,
    reconstruction::Endpoint,
};
use l2_audit::ForensicScope;
use l2_discovery::NetworkAddress;

fn sample_scope() -> ForensicScope {
    ForensicScope {
        section: 0,
        interface: 0,
        vlan_ids: Vec::new(),
        vlan_aux: None,
        cooked_ifindex: None,
    }
}

fn sample_data_session<'a>(
    run_node: u64,
    run_blob: String,
    client: &Endpoint,
    server: &Endpoint,
) -> SessionNodes<'a> {
    let run = RunNodes {
        id: run_node,
        blob: run_blob,
        offset: 0,
        bytes: b"payload",
        start_known: true,
        end_observed: true,
        origins: Vec::new(),
        mappings: Vec::new(),
        ftp: ParseReport {
            status: ParseStatus::Complete,
            findings: Vec::new(),
            unparsed: Vec::new(),
            budget_omissions: Vec::new(),
        },
    };
    let data_direction = DirectionNodes {
        id: 11,
        source: server.clone(),
        destination: client.clone(),
        start_known: true,
        end_observed: true,
        sequence_ambiguous: false,
        runs: vec![run],
    };
    let peer_direction = DirectionNodes {
        id: 12,
        source: client.clone(),
        destination: server.clone(),
        start_known: true,
        end_observed: true,
        sequence_ambiguous: false,
        runs: Vec::new(),
    };
    // Data session has control_episode = 7, while the FTP control session has control_episode = 2
    SessionNodes {
        session_index: 7,
        control_episode: 7,
        id: 10,
        scope: sample_scope(),
        generation_ambiguous: false,
        directions: [data_direction, peer_direction],
    }
}

fn sample_control_binding(client: Endpoint, server: Endpoint, item: &FtpItem) -> EventBinding<'_> {
    EventBinding {
        event: FtpControlEvent {
            scope: sample_scope(),
            packet: 3,
            control_episode: 2,
            source: client,
            destination: server,
            range: ByteRange::new(0, 12),
            status: ParseStatus::Complete,
            kind: FtpControlEventKind::Transfer {
                action: FtpTransferAction::Retrieve,
            },
        },
        item,
        line_origins: Vec::new(),
        argument_origins: None,
        session_index: 2,
        direction_index: 0,
        run_index: 0,
        control_node: 1,
        order: EventOrder {
            packet: 3,
            stream_offset: 0,
            session_index: 2,
            direction_index: 0,
            run_index: 0,
        },
    }
}

fn sample_association() -> (
    FtpEndpointCandidate,
    FtpTransferAssessment,
    FtpSessionCandidate,
) {
    let endpoint = FtpEndpointCandidate {
        mode: FtpDataMode::Passive,
        endpoint_packet: 2,
        endpoint_range: ByteRange::new(0, 10),
        endpoint: FtpEndpoint {
            address: Some(NetworkAddress::Ipv4([192, 0, 2, 2])),
            port: 20_000,
        },
        effective_address: NetworkAddress::Ipv4([192, 0, 2, 2]),
        address_source: FtpEndpointAddressSource::Advertised,
        truncated: false,
        sessions: Vec::new(),
    };
    let assessment = FtpTransferAssessment {
        packet: 3,
        range: ByteRange::new(0, 12),
        action: FtpTransferAction::Retrieve,
        status: FtpAssociationStatus::Candidates,
        boundary_ambiguous: false,
        truncated: false,
        endpoint_candidates: Vec::new(),
    };
    let association = FtpSessionCandidate {
        session_index: 7,
        direction: FtpDataDirection::PassiveControlPeerToEndpoint,
        opened_before_transfer: false,
        generation_ambiguous: false,
        initiator_matches_expected: Some(true),
        direction_ambiguous: false,
        association_status: FtpSessionAssociationStatus::Unique,
    };
    (endpoint, assessment, association)
}

#[test]
fn data_candidate_records_control_session_episode_index() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let source = case.add_source("ftp.pcap", "capture", 64, &crate::sha256(&[0_u8; 64]), None)?;
    let run_node = case.add_bytes_node("tcp_byte_run", b"payload", Vec::new(), json!({}))?;
    let run_blob = case
        .node(run_node)
        .and_then(|node| node.blob.clone())
        .ok_or("missing run blob")?;
    let transfer_node = case.add_node("ftp_transfer_candidate", None, Vec::new(), json!({}))?;
    let records = BTreeMap::new();
    let mut context = Context {
        case: &mut case,
        source: &source,
        records: &records,
        packet_nodes: BTreeMap::new(),
        incomplete: false,
    };
    let client = Endpoint {
        address: NetworkAddress::Ipv4([192, 0, 2, 1]),
        port: 40_000,
    };
    let server = Endpoint {
        address: NetworkAddress::Ipv4([192, 0, 2, 2]),
        port: 20_000,
    };
    let data_session = sample_data_session(run_node, run_blob, &client, &server);
    let ftp_item = FtpItem {
        range: ByteRange::new(0, 12),
        status: ParseStatus::Complete,
        kind: FtpKind::Command(FtpCommand {
            verb_range: ByteRange::new(0, 4),
            argument_range: Some(ByteRange::new(5, 5)),
            action: FtpCommandAction::Retrieve,
            endpoint: None,
        }),
    };
    let binding = sample_control_binding(client, server, &ftp_item);
    let (endpoint, assessment, association) = sample_association();
    let first_dir = data_session.directions.first().ok_or("missing direction")?;
    let first_run = first_dir.runs.first().ok_or("missing run")?;
    let candidate = DataCandidate {
        session: &data_session,
        direction: first_dir,
        run: first_run,
        binding: &binding,
        endpoint: &endpoint,
        assessment: &assessment,
        association: &association,
        connection_direction_node: 12,
        transfer_node,
    };
    let node_id = add_data_candidate(&mut context, &candidate)?;
    let node = context.case.node(node_id).ok_or("missing node")?;
    assert_eq!(node.details.get("control_episode"), Some(&json!(2)));
    Ok(())
}
