//! Index unresolved record outputs without merging the parser receipts that explain them

use crate::workbench::recovery_executor::{FirstNode, RecoveryExecutionError};
use l2_workbench::evidence::{Case, MAX_NODE_DETAILS_BYTES, Node};
use sha2::{Digest, Sha256};

// Allow 20 decimal digits and a separator per ID, with room for the fixed metadata
pub(super) const MAX_INDEXED_INPUTS: usize = MAX_NODE_DETAILS_BYTES / 32;
pub(in crate::workbench) type CandidateKey = [u8; 32];
pub(in crate::workbench) type CandidateIndex = FirstNode<32>;

fn key(inputs: &[u64], group: u64, payload: [u8; 32]) -> CandidateKey {
    let mut hash = Sha256::new();
    hash.update(payload);
    hash.update(group.to_le_bytes());
    for input in inputs {
        hash.update(input.to_le_bytes());
    }
    hash.finalize().into()
}

// A compact group is eligible only with one record per distinct input. Read
// the committed projection on restore so aborted transactions leave no aliases
fn members<'a>(node: &Node, buffer: &'a mut [u64; MAX_INDEXED_INPUTS]) -> Option<&'a [u64]> {
    let count = usize::try_from(node.details.get("input_count")?.as_u64()?).ok()?;
    let inputs = buffer.get_mut(..count)?;
    match inputs {
        [] => return None,
        [id] => *id = node.details.get("input_node")?.as_u64()?,
        _ => {
            let values = node.details.get("input_nodes")?.as_array()?;
            if values.len() != count {
                return None;
            }
            for (slot, value) in inputs.iter_mut().zip(values) {
                *slot = value.as_u64()?;
            }
        }
    }
    Some(inputs)
}

pub(in crate::workbench) fn candidate_key(node: &Node) -> Option<CandidateKey> {
    if node.kind != "record_candidate"
        || node.details.get("group_details")?.as_str()? != "parse_receipt"
        || node.details.get("completion_basis")?.as_str()? != "observed_prefix_only"
        || node.details.get("record_count")? != node.details.get("input_count")?
    {
        return None;
    }
    let digest = node.blob.as_deref()?.strip_prefix("sha256:")?;
    Some(key(
        members(node, &mut [0; MAX_INDEXED_INPUTS])?,
        node.details.get("group_index")?.as_u64()?,
        l2_workbench::parse_sha256_digest(digest)?,
    ))
}

pub(super) fn representative(
    case: &Case,
    index: &CandidateIndex,
    inputs: &[u64],
    group: usize,
    bytes: &[u8],
) -> Result<Option<u64>, RecoveryExecutionError> {
    if inputs.is_empty() || inputs.len() > MAX_INDEXED_INPUTS {
        return Ok(None);
    }
    let Ok(group) = u64::try_from(group) else {
        return Ok(None);
    };
    let Some(id) = index.get(&key(inputs, group, Sha256::digest(bytes).into()))? else {
        return Ok(None);
    };
    // Index hits are hints. Check the exact ordered origins, ordinal and payload
    Ok(case.node(id).and_then(|node| {
        (node.details.get("group_index")?.as_u64()? == group
            && members(node, &mut [0; MAX_INDEXED_INPUTS])? == inputs
            && case.blob(node.blob.as_deref()?)?.bytes == bytes)
            .then_some(id)
    }))
}
