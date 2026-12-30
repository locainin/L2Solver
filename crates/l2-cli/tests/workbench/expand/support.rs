use super::*;

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) fn expand_raw(bytes: &[u8], extra_args: &[&str]) -> TestResult<(u64, Output)> {
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_object", bytes, Vec::new(), json!({}))?;
    let input_arg = input.to_string();
    let mut args = vec!["expand", "-", "--node", &input_arg];
    args.extend_from_slice(extra_args);
    Ok((input, run(&args, &case.to_json()?)?))
}

pub(super) fn expand_ok(bytes: &[u8], extra_args: &[&str]) -> TestResult<(u64, Case)> {
    let (input, output) = expand_raw(bytes, extra_args)?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok((input, Case::from_json(&output.stdout)?))
}

pub(super) fn expand_code(bytes: &[u8], extra_args: &[&str], code: i32) -> TestResult<(u64, Case)> {
    let (input, output) = expand_raw(bytes, extra_args)?;
    assert_eq!(output.status.code(), Some(code));
    Ok((input, Case::from_json(&output.stdout)?))
}

pub(super) fn parsed_edge_reason(case: &Case, input: u64, kind: &str) -> TestResult<String> {
    let structure = find_node(case, kind)?;
    Ok(case
        .edges()?
        .iter()
        .find(|e| e.from == input && e.to == structure.id && e.relation == "parsed_as")
        .ok_or("structure parsed_as edge is missing")?
        .reason
        .clone())
}

pub(super) fn has_omission(case: &Case, kind: &str, key: &str, expected: &Value) -> bool {
    case.nodes()
        .iter()
        .any(|n| n.kind == kind && n.details.get(key) == Some(expected))
}

pub(super) fn find_node<'a>(case: &'a Case, kind: &str) -> TestResult<&'a Node> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind)
        .ok_or_else(|| format!("missing {kind} node").into())
}

pub(super) fn blob_bytes<'a>(case: &'a Case, node: &Node) -> TestResult<&'a [u8]> {
    let blob = node.blob.as_deref().ok_or("node has no byte blob")?;
    Ok(case
        .blobs()
        .iter()
        .find(|c| c.id == blob)
        .ok_or("missing node blob")?
        .bytes
        .as_slice())
}

pub(super) fn find_byte_node<'a>(case: &'a Case, kind: &str, bytes: &[u8]) -> Option<&'a Node> {
    let blob_id = format!("sha256:{}", l2_workbench::sha256(bytes));
    case.nodes()
        .iter()
        .find(|n| n.kind == kind && n.blob.as_deref() == Some(blob_id.as_str()))
}

pub(super) fn png(extra_chunks: &[([u8; 4], &[u8])]) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1_u32.to_be_bytes());
    ihdr.extend_from_slice(&1_u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut bytes, *b"IHDR", &ihdr);
    for &(kind, payload) in extra_chunks {
        png_chunk(&mut bytes, kind, payload);
    }
    png_chunk(&mut bytes, *b"IEND", &[]);
    bytes
}

pub(super) fn png_chunk(output: &mut Vec<u8>, kind: [u8; 4], payload: &[u8]) {
    output.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    output.extend_from_slice(&kind);
    output.extend_from_slice(payload);
    let mut checksum_input = kind.to_vec();
    checksum_input.extend_from_slice(payload);
    output.extend_from_slice(&crc32(&checksum_input).to_be_bytes());
}

pub(super) fn stored_zip_with_bad_descriptor(name: &[u8], content: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = stored_zip(name, content)?;
    let desc_start = 30_usize
        .checked_add(name.len())
        .and_then(|o| o.checked_add(content.len()))
        .ok_or("ZIP member boundary overflowed")?;
    let old_eocd = bytes.len().checked_sub(22).ok_or("ZIP EOCD is missing")?;
    let central = old_eocd
        .checked_sub(46_usize.checked_add(name.len()).ok_or("central overflow")?)
        .ok_or("ZIP central header is missing")?;

    let flag = (1_u16 << 3).to_le_bytes();
    bytes
        .get_mut(6..8)
        .ok_or("local flags missing")?
        .copy_from_slice(&flag);
    bytes.get_mut(14..26).ok_or("local sizes missing")?.fill(0);
    bytes
        .get_mut(central + 8..central + 10)
        .ok_or("central flags missing")?
        .copy_from_slice(&flag);

    let size = u32::try_from(content.len())?;
    let descriptor: Vec<u8> = [0x0807_4b50_u32, crc32(content) ^ 1, size, size]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    bytes.splice(desc_start..desc_start, descriptor);

    let new_eocd = old_eocd.checked_add(16).ok_or("EOCD offset overflowed")?;
    let dir_off = u32::try_from(desc_start.checked_add(16).ok_or("dir offset overflowed")?)?;
    bytes
        .get_mut(new_eocd + 16..new_eocd + 20)
        .ok_or("central directory offset missing")?
        .copy_from_slice(&dir_off.to_le_bytes());
    Ok(bytes)
}

pub(super) fn assert_contains_member_edge(case: &Case, parent: u64, member: u64) -> TestResult<()> {
    assert!(
        case.edges()?
            .iter()
            .any(|e| e.from == parent && e.to == member && e.relation == "contains_member")
    );
    Ok(())
}
