//! Store large provenance lists in bounded rows without changing the logical node digest

use super::{Io, PAGE, invalid, seal::Section};
use crate::evidence::{
    MAX_NODE_RANGES, MAX_TOTAL_SOURCE_RANGES, Node, SourceRange, case::validate_range_count,
};
use rusqlite::{Connection, params};
use std::io::Result;

pub(super) fn store(db: &Connection, seal: &mut Section, node: &Node) -> Result<()> {
    let external = node.ranges.len() > MAX_NODE_RANGES;
    let body = if external {
        // A tuple distinguishes a split record from existing inline node objects
        seal.push_json(node)?;
        let header = Node {
            id: node.id,
            kind: node.kind.clone(),
            blob: node.blob.clone(),
            ranges: Vec::new(),
            details: node.details.clone(),
        };
        serde_json::to_vec(&(header, node.ranges.len()))?
    } else {
        let bytes = serde_json::to_vec(node)?;
        seal.push(&bytes)?;
        bytes
    };
    db.prepare_cached("INSERT INTO nodes VALUES(?1,?2,?3)")
        .io()?
        .execute(params![node.id, body, node.blob])
        .io()?;
    if external {
        let mut statement = db
            .prepare_cached("INSERT INTO node_ranges VALUES(?1,?2,?3)")
            .io()?;
        for (part, ranges) in node.ranges.chunks(PAGE).enumerate() {
            statement
                .execute(params![node.id, part, serde_json::to_vec(ranges)?])
                .io()?;
        }
    }
    Ok(())
}

pub(super) fn decode(db: &Connection, bytes: &[u8]) -> Result<Node> {
    if bytes.first() != Some(&b'[') {
        return Ok(serde_json::from_slice(bytes)?);
    }
    let (mut node, count): (Node, usize) = serde_json::from_slice(bytes)?;
    if !node.ranges.is_empty() || count <= MAX_NODE_RANGES || count > MAX_TOTAL_SOURCE_RANGES {
        return Err(invalid("invalid split node range count"));
    }
    validate_range_count(&node.kind, &node.details, count).io()?;
    let mut query = db
        .prepare_cached("SELECT part,body FROM node_ranges WHERE node=?1 ORDER BY part")
        .io()?;
    let mut rows = query.query([node.id]).io()?;
    while let Some(row) = rows.next().io()? {
        let offset = node.ranges.len();
        let ranges: Vec<SourceRange> =
            serde_json::from_slice(row.get_ref(1).io()?.as_blob().io()?)?;
        if offset == count
            || row.get::<_, usize>(0).io()? != offset / PAGE
            || ranges.len() != (count - offset).min(PAGE)
        {
            return Err(invalid("invalid node range page"));
        }
        node.ranges.try_reserve(ranges.len()).io()?;
        node.ranges.extend(ranges);
    }
    if node.ranges.len() != count {
        return Err(invalid("missing node range page"));
    }
    Ok(node)
}
