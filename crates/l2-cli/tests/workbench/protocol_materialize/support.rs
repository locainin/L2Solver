use super::*;

pub(super) fn overlapping_run_case(
    mappings: &[(usize, u64, u64, u64)],
) -> Result<Case, Box<dyn Error>> {
    let source_bytes = b"abcdefghcdefefghcd";
    let mut case = Case::new();
    let source = case.add_source(
        "retransmissions.pcap",
        "capture",
        u64::try_from(source_bytes.len())?,
        &l2_workbench::sha256(source_bytes),
        None,
    )?;
    let mappings = mappings
        .iter()
        .map(|&(offset, source_offset, length, packet)| ByteMapping {
            offset,
            range: SourceRange {
                source: source.clone(),
                packet: Some(packet),
                offset: source_offset,
                length,
            },
        })
        .collect::<Vec<_>>();
    case.add_mapped_bytes_node("tcp_byte_run", b"abcdefgh", &mappings, json!({}))?;
    Ok(case)
}

pub(super) fn tcp_run_case(bytes: &[u8]) -> Result<Case, Box<dyn Error>> {
    let mut case = Case::new();
    let source = case.add_source(
        "capture.pcap",
        "capture",
        u64::try_from(2_000 + bytes.len())?,
        &l2_workbench::sha256(b"synthetic capture identity"),
        None,
    )?;
    let split = bytes.len() / 3;
    let mappings = [
        ByteMapping {
            offset: 0,
            range: SourceRange {
                source: source.clone(),
                packet: Some(1),
                offset: 100,
                length: u64::try_from(split)?,
            },
        },
        ByteMapping {
            offset: split,
            range: SourceRange {
                source,
                packet: Some(2),
                offset: 1_000,
                length: u64::try_from(bytes.len() - split)?,
            },
        },
    ];
    case.add_mapped_bytes_node("tcp_byte_run", bytes, &mappings, json!({}))?;
    Ok(case)
}

pub(super) fn tcp_run_id(case: &Case) -> Result<u64, Box<dyn Error>> {
    case.nodes()
        .iter()
        .find(|node| node.kind == "tcp_byte_run")
        .map(|node| node.id)
        .ok_or_else(|| "TCP byte run is missing".into())
}

pub(super) fn mapping_shapes(mappings: &[ByteMapping]) -> Vec<(usize, SourceRange)> {
    mappings
        .iter()
        .map(|mapping| (mapping.offset, mapping.range.clone()))
        .collect()
}

pub(super) fn blob_bytes<'a>(
    case: &'a Case,
    node: &l2_workbench::evidence::Node,
) -> Result<&'a [u8], Box<dyn Error>> {
    let blob_id = node.blob.as_deref().ok_or("node blob is missing")?;
    case.blobs()
        .iter()
        .find(|blob| blob.id == blob_id)
        .map(|blob| blob.bytes.as_slice())
        .ok_or_else(|| "node blob is not retained".into())
}

pub(super) fn node_bytes_by_kind<'a>(
    case: &'a Case,
    kind: &str,
) -> Result<&'a [u8], Box<dyn Error>> {
    let node = case
        .nodes()
        .iter()
        .find(|node| node.kind == kind)
        .ok_or_else(|| format!("node kind {kind} is missing"))?;
    blob_bytes(case, node)
}

pub(super) fn empty_zip() -> Vec<u8> {
    [b"PK\x05\x06".as_slice(), &[0; 18]].concat()
}

pub(super) fn materialize(
    case: &Case,
    run_id: u64,
    options: &[&str],
) -> Result<std::process::Output, Box<dyn Error>> {
    let id = run_id.to_string();
    let mut args = vec!["materialize-frames", "-", "--node", &id];
    args.extend_from_slice(options);
    run(&args, &case.to_json()?)
}

pub(super) fn frames(case: &Case) -> Vec<&l2_workbench::evidence::Node> {
    case.nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .collect()
}
