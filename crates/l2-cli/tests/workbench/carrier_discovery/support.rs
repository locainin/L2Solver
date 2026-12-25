use super::*;

pub(super) struct PacketCaseFixture {
    pub(super) case_path: PathBuf,
    pub(super) source_paths: Vec<PathBuf>,
    pub(super) node_ids: Vec<u64>,
}

pub(super) fn tcp_frame(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    crate::packet_support::tcp_frame_on_connection(40_000, 443, false, 1, 0, 0x18, payload)
}

pub(super) fn save_case_with_packets(
    directory: &std::path::Path,
    payloads: &[&[u8]],
) -> Result<PacketCaseFixture, Box<dyn Error>> {
    let frames = payloads
        .iter()
        .map(|payload| tcp_frame(payload))
        .collect::<Result<Vec<_>, _>>()?;
    let mut capture = Vec::new();
    let mut offsets = Vec::new();
    for frame in &frames {
        offsets.push(capture.len());
        capture.extend_from_slice(frame);
    }
    let capture_path = directory.join("capture.bin");
    fs::write(&capture_path, &capture)?;

    let mut case = Case::new();
    let source_id = case.add_source(
        "capture.bin",
        "capture",
        u64::try_from(capture.len())?,
        &l2_workbench::sha256(&capture),
        None,
    )?;
    let episode_ids = (0..payloads.len())
        .map(|index| {
            case.add_node(
                "tcp_episode",
                None,
                Vec::new(),
                json!({
                    "scope":"capture/interface-0",
                    "generation_ambiguous":false,
                    "episode_index":index
                }),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let node_ids = add_packet_nodes(&mut case, &frames, &offsets, &source_id, &episode_ids)?;
    let case_path = directory.join("case.json");
    fs::write(&case_path, case.to_json()?)?;
    Ok(PacketCaseFixture {
        case_path,
        source_paths: vec![capture_path],
        node_ids,
    })
}

pub(super) fn add_packet_nodes(
    case: &mut Case,
    frames: &[Vec<u8>],
    offsets: &[usize],
    source_id: &str,
    episode_ids: &[u64],
) -> Result<Vec<u64>, Box<dyn Error>> {
    let mut node_ids = Vec::with_capacity(frames.len());
    for (index, frame) in frames.iter().enumerate() {
        let packet_number = u64::try_from(index + 1)?;
        let offset = u64::try_from(
            *offsets
                .get(index)
                .ok_or("packet fixture is missing its source offset")?,
        )?;
        let frame_length = u64::try_from(frame.len())?;
        let node_id = case.add_bytes_node(
            "packet",
            frame,
            vec![SourceRange {
                source: source_id.to_owned(),
                packet: Some(packet_number),
                offset,
                length: frame_length,
            }],
            json!({
                "link_type": 1,
                "record": packet_number,
                "scope": "capture/interface-0/vlan-none",
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
                "source_port": 40000,
                "destination_port": 443,
                "truncated": false,
                "fragmented": false
            }),
        )?;
        let episode = *episode_ids
            .get(index)
            .ok_or("packet fixture is missing its episode")?;
        case.add_edge(Edge {
            from: node_id,
            to: episode,
            relation: "supports".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "packet belongs to one fixture session".to_owned(),
        })?;
        node_ids.push(node_id);
    }
    Ok(node_ids)
}

pub(super) fn write_discovery_plan(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    fs::write(
        path,
        serde_json::to_vec(&json!({
            "widths": [7, 8],
            "phases": [0],
            "start_offsets": [0, 1],
            "reset_modes": ["per_sample"],
            "sample_orders": ["input_order"],
            "remainder": "reject",
            "max_input_bytes": 1024,
            "max_work_bytes": 4096,
            "max_candidates": 1,
            "minimum_printable_run_bytes": 4,
            "max_report_bytes": 4096,
            "constraints": [{"kind":"length", "bytes":4}, {"kind":"utf8"}]
        }))?,
    )?;
    Ok(())
}
