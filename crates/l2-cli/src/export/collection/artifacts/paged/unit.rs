//! Load one validation input and the witnesses used to test its exportability

use super::{Projection, Result};
use crate::workbench::artifact_export::ArtifactGraph;
use l2_workbench::{
    evidence::{Blob, DiskGraph, EvidenceStatus, GraphRead, Node},
    job::{MemoryBudget, MemoryClass, MemoryLease},
};
use std::{borrow::Cow, io};

pub(super) struct Unit<'a> {
    graph: &'a DiskGraph,
    nodes: Vec<Node>,
    blobs: Vec<Blob>,
    links: Vec<(u64, u64, &'static str)>,
    memory: Option<MemoryLease>,
}

impl ArtifactGraph for Unit<'_> {
    fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    fn node(&self, id: u64) -> Option<&Node> {
        self.nodes
            .binary_search_by_key(&id, |n| n.id)
            .ok()
            .and_then(|i| self.nodes.get(i))
    }

    fn blob(&self, id: &str) -> Option<&Blob> {
        self.blobs.iter().find(|b| b.id == id)
    }

    fn has_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
    ) -> io::Result<bool> {
        Ok(status == EvidenceStatus::Observed
            && self.links.binary_search(&(from, to, relation)).is_ok())
    }

    fn resolve(&self, id: u64) -> io::Result<Option<Cow<'_, Node>>> {
        if let Some(node) = self.node(id) {
            return Ok(Some(Cow::Borrowed(node)));
        }
        Ok(read_node(self.graph, id)?.map(Cow::Owned))
    }
}

fn read_node(graph: &DiskGraph, id: u64) -> io::Result<Option<Node>> {
    let Some(cursor) = id.checked_sub(1) else {
        return Ok(None);
    };
    Ok(graph.node_page(cursor, 1)?.pop().filter(|n| n.id == id))
}

impl<'a> Unit<'a> {
    pub(super) fn load(
        source: &Projection<'a>,
        id: u64,
        validate: bool,
        memory: Option<&MemoryBudget>,
    ) -> Result<Self> {
        let mut unit = Self {
            graph: source.graph,
            nodes: Vec::new(),
            blobs: Vec::new(),
            links: Vec::new(),
            memory: memory
                .map(|m| m.try_reserve(MemoryClass::Publication, 0))
                .transpose()?,
        };
        unit.add(id)?;
        // A selected object can be both an archive member and a nested archive
        // or a PNG validation input. Preserve those distinct parent roles
        let root = unit.node(id).ok_or("missing artifact input")?;
        let parent = match root.kind.as_str() {
            "archive_member" => root.details.get("archive_node"),
            "png_structure" => root.details.get("input_node"),
            "png_trailing_data" => root.details.get("structure_node"),
            _ => None,
        }
        .and_then(serde_json::Value::as_u64);
        let is_trailer = root.kind == "png_trailing_data";
        let is_member = root.kind == "archive_member";
        unit.witnesses(source, id, validate, false)?;
        if validate && let Some(parent) = parent {
            unit.add(parent)?;
            unit.link(source, id)?;
            unit.witnesses(source, parent, false, is_member)?;
            if is_trailer
                && let Some(input) = unit
                    .node(parent)
                    .and_then(|n| n.details.get("input_node"))
                    .and_then(serde_json::Value::as_u64)
            {
                unit.add(input)?;
                unit.link(source, parent)?;
                unit.witnesses(source, input, false, false)?;
            }
        }
        // A validator may check every candidate signature on a dense input
        // Keep relationship tests logarithmic even when several roles overlap
        unit.links.sort_unstable();
        unit.links.dedup();
        // The immutable validator needs contiguous bytes for one input. Fetch
        // those bytes in bounded windows, charging them before allocation
        for n in &unit.nodes {
            if let Some(blob) = n.blob.as_deref()
                && !unit.blobs.iter().any(|b| b.id == blob)
            {
                let size = source.graph.blob_length(blob)?;
                charge(
                    &mut unit.memory,
                    size.checked_add(256).ok_or("blob charge overflow")?,
                )?;
                let mut bytes = Vec::new();
                let len = usize::try_from(size)?;
                bytes.try_reserve_exact(len)?;
                while bytes.len() < len {
                    source.check()?;
                    let take = (len - bytes.len()).min(64 * 1024);
                    bytes.extend_from_slice(&source.graph.blob_range(
                        blob,
                        u64::try_from(bytes.len())?,
                        take,
                    )?);
                }
                crate::retained_memory::grow_vec_optional(&mut unit.blobs, &mut unit.memory, 1)?;
                unit.blobs.push(Blob {
                    id: blob.to_owned(),
                    bytes,
                });
            }
        }
        Ok(unit)
    }

    fn add(&mut self, id: u64) -> Result<()> {
        let Err(position) = self.nodes.binary_search_by_key(&id, |n| n.id) else {
            return Ok(());
        };
        let node = read_node(self.graph, id)?.ok_or("missing artifact dependency")?;
        let bytes = node
            .owned_heap_bytes()
            .ok_or("artifact node charge overflow")?;
        charge(
            &mut self.memory,
            u64::try_from(bytes)?
                .checked_add(256)
                .ok_or("artifact charge overflow")?,
        )?;
        crate::retained_memory::grow_vec_optional(&mut self.nodes, &mut self.memory, 1)?;
        self.nodes.insert(position, node);
        Ok(())
    }

    fn witnesses(
        &mut self,
        source: &Projection<'_>,
        parent: u64,
        validate: bool,
        archive: bool,
    ) -> Result<()> {
        let mut statement = source
            .db
            .prepare_cached("SELECT id,role,observed FROM witnesses WHERE parent=?1 ORDER BY id")?;
        let mut rows = statement.query([parent])?;
        while let Some(row) = rows.next()? {
            source.check()?;
            let role: String = row.get(1)?;
            let observed: bool = row.get(2)?;
            let include = match role.as_str() {
                "byte_mapping_receipt" => observed,
                "file_signature_match" => !archive,
                "archive_structure" => (validate || archive) && observed,
                "der_structure" | "png_structure" => validate && observed,
                _ => false,
            };
            if include {
                let id = row.get(0)?;
                self.add(id)?;
                if observed {
                    self.add_link(parent, id)?;
                }
            }
        }
        Ok(())
    }

    fn link(&mut self, source: &Projection<'_>, id: u64) -> Result<()> {
        use rusqlite::OptionalExtension;
        if let Some(parent) = source
            .db
            .prepare_cached("SELECT parent FROM witnesses WHERE id=?1 AND observed=1")?
            .query_row([id], |r| r.get(0))
            .optional()?
        {
            self.add_link(parent, id)?;
        }
        Ok(())
    }

    fn add_link(&mut self, parent: u64, id: u64) -> Result<()> {
        let witness = self
            .node(id)
            .and_then(super::witness)
            .ok_or("missing artifact relationship")?;
        if witness.0 != parent {
            return Err("artifact witness has wrong parent".into());
        }
        crate::retained_memory::grow_vec_optional(&mut self.links, &mut self.memory, 1)?;
        self.links.push((parent, id, witness.1));
        Ok(())
    }
}

fn charge(memory: &mut Option<MemoryLease>, bytes: u64) -> Result<()> {
    if let Some(lease) = memory {
        lease.try_resize(
            lease
                .bytes()
                .checked_add(bytes)
                .ok_or("artifact unit memory overflow")?,
        )?;
    }
    Ok(())
}
