//! Check member geometry against the exact decoded stream and both derivation links

use super::{Index, Ledger, details, invalid};
use l2_workbench::evidence::{Edge, EvidenceStatus, Node};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Default)]
pub(super) struct Archives {
    tables: Index<Archive>,
    links: Index<(u64, bool)>,
}

#[derive(Serialize, Deserialize)]
struct Archive {
    length: usize,
    remaining: usize,
    next_header: usize,
    next_index: usize,
}

#[derive(Deserialize)]
struct Receipt {
    version: usize,
    input_node: u64,
    input_length: usize,
    regular_files: usize,
    framing: String,
    generic_framing: String,
}

#[derive(Deserialize)]
struct FileRecord {
    receipt_node: u64,
    member_index: usize,
    header_offset: usize,
    data_offset: usize,
    length: usize,
    name: String,
}

impl Ledger {
    pub(super) fn tar_receipt(&mut self, node: &Node, length: Option<usize>) -> io::Result<()> {
        let r: Receipt = details(node)?;
        let digest = node
            .blob
            .as_deref()
            .and_then(|id| id.strip_prefix("sha256:"));
        if r.version != 1
            || r.framing != "posix_ustar"
            || r.generic_framing != "excluded_by_fast_native_archive_policy"
            || !node.ranges.is_empty()
            || r.input_node >= node.id
            || length != Some(r.input_length)
            || !r.input_length.is_multiple_of(512)
            || r.regular_files == 0
            || r.regular_files > (r.input_length / 512).saturating_sub(2)
            || !self.decoded.require(r.input_node)?
            || !self.runs.matches(r.input_node, |(size, sha)| {
                *size == r.input_length && Some(sha.as_str()) == digest
            })?
        {
            return Err(invalid("invalid decoded TAR receipt"));
        }
        self.tar.tables.insert(
            node.id,
            Archive {
                length: r.input_length,
                remaining: r.regular_files,
                next_header: 0,
                next_index: 0,
            },
        )?;
        self.tar.links.insert(node.id, (r.input_node, false))
    }
}

impl Archives {
    pub(super) fn member(&mut self, node: &Node, length: Option<usize>) -> io::Result<()> {
        let m: FileRecord = details(node)?;
        if m.receipt_node >= node.id
            || !node.ranges.is_empty()
            || m.name.is_empty()
            || node.blob.is_none()
            || length != Some(m.length)
            || !self
                .tables
                .update(m.receipt_node, |archive| archive.account(&m))?
        {
            return Err(invalid("invalid TAR member"));
        }
        self.links.insert(node.id, (m.receipt_node, false))
    }

    pub(super) fn derived(&mut self, edge: &Edge) -> io::Result<()> {
        if !self.links.is_empty() {
            self.links.update(edge.from, |(parent, linked)| {
                if *linked || *parent != edge.to || edge.status != EvidenceStatus::Observed {
                    return Err(invalid("incorrect TAR parent"));
                }
                *linked = true;
                Ok(())
            })?;
        }
        Ok(())
    }

    pub(super) fn finish(self) -> io::Result<()> {
        self.links.finish(|(_, linked)| {
            if linked {
                Ok(())
            } else {
                Err(invalid("missing TAR derivation link"))
            }
        })?;
        self.tables.finish(|a| {
            if a.remaining == 0 {
                Ok(())
            } else {
                Err(invalid("missing TAR member"))
            }
        })
    }
}

impl Archive {
    fn account(&mut self, m: &FileRecord) -> io::Result<()> {
        // Directory entries can occupy gaps, each exactly one empty header
        let start = m
            .member_index
            .checked_sub(self.next_index)
            .and_then(|n| n.checked_mul(512))
            .and_then(|n| self.next_header.checked_add(n));
        let end = m
            .data_offset
            .checked_add(m.length)
            .and_then(|n| n.checked_next_multiple_of(512));
        if self.remaining == 0
            || start != Some(m.header_offset)
            || m.header_offset.checked_add(512) != Some(m.data_offset)
            || end.is_none_or(|n| n > self.length.saturating_sub(1024))
        {
            return Err(invalid("TAR member overlaps a header or terminator"));
        }
        self.next_header = end.ok_or_else(|| invalid("TAR size overflow"))?;
        self.next_index = m
            .member_index
            .checked_add(1)
            .ok_or_else(|| invalid("TAR index overflow"))?;
        self.remaining -= 1;
        Ok(())
    }
}
