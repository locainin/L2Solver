//! Content identity independent of transaction batching and physical group boundaries

use super::{Io, invalid};
use crate::serialization::Sha256Writer;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::io::Result;

/// Stable graph totals and a canonical identity of the ordered logical contents
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphMetadata {
    /// Exact source records
    pub sources: u64,
    /// Distinct content-addressed blobs
    pub blobs: u64,
    /// Total bytes in the blob store
    pub blob_bytes: u64,
    /// Number of nodes
    pub nodes: u64,
    /// Number of directed links, including repeated observations
    pub edges: u64,
    /// Recorded statements describing known limitations
    pub limitations: u64,
    /// Acquisition flag supplied by the Case
    pub collection_complete: bool,
    /// Lowercase digest over ordered sections and Case policy
    pub sha256: String,
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Section {
    pub count: u64,
    digest: [u8; 32],
}

impl Section {
    const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(super) fn push(&mut self, body: &[u8]) -> Result<()> {
        self.push_parts(&[body])
    }

    pub(super) fn push_parts(&mut self, parts: &[&[u8]]) -> Result<()> {
        let mut digest = Sha256Writer::new();
        digest.update(self.digest);
        for part in parts {
            digest.update(part);
        }
        self.finish(digest)
    }

    // Stream canonical JSON directly into the same digest as inline records
    pub(super) fn push_json(&mut self, value: &impl Serialize) -> Result<()> {
        let mut digest = Sha256Writer::new();
        digest.update(self.digest);
        serde_json::to_writer(&mut digest, value)?;
        self.finish(digest)
    }

    fn finish(&mut self, digest: Sha256Writer) -> Result<()> {
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| invalid("graph ordinal overflow"))?;
        // Each transition has a fixed-width prefix. Section positions are
        // part of the manifest, so changing order changes the sealed identity
        self.digest = digest.finalize();
        Ok(())
    }
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seal {
    pub incomplete: bool,
    pub blob_limit: Option<usize>,
    pub blob_bytes: u64,
    pub sources: Section,
    pub blobs: Section,
    // Omission preserves the exact manifest and identity of existing graphs
    #[serde(default, skip_serializing_if = "Section::is_empty")]
    pub receipts: Section,
    pub nodes: Section,
    pub edges: Section,
    pub limitations: Section,
}

impl Seal {
    pub(super) fn save(&self, db: &Connection) -> Result<()> {
        let body = serde_json::to_vec(self)?;
        db.execute(
            "INSERT INTO manifest VALUES(1,?1,?2) ON CONFLICT(id)
             DO UPDATE SET body=excluded.body,digest=excluded.digest",
            params![body, crate::sha256(&body)],
        )
        .io()?;
        Ok(())
    }

    pub(super) fn load(db: &Connection) -> Result<Self> {
        let (body, digest): (Vec<u8>, String) = db
            .query_row("SELECT body,digest FROM manifest WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .io()?;
        if body.len() > 4096 || !crate::hashing::sha256_matches(&body, &digest) {
            return Err(invalid("invalid evidence manifest digest"));
        }
        let value: Self = serde_json::from_slice(&body)?;
        if value.blob_limit == Some(0) || serde_json::to_vec(&value)? != body {
            return Err(invalid("noncanonical evidence manifest"));
        }
        Ok(value)
    }

    pub(super) fn metadata(&self) -> Result<GraphMetadata> {
        Ok(GraphMetadata {
            sources: self.sources.count,
            blobs: self.blobs.count,
            blob_bytes: self.blob_bytes,
            nodes: self.nodes.count,
            edges: self.edges.count,
            collection_complete: !self.incomplete,
            limitations: self.limitations.count,
            sha256: crate::sha256(&serde_json::to_vec(self)?),
        })
    }

    pub(super) fn blob(&mut self, id: &str, length: u64) -> Result<()> {
        self.blob_bytes = self
            .blob_bytes
            .checked_add(length)
            .ok_or_else(|| invalid("graph blob bytes overflow"))?;
        if self
            .blob_limit
            .is_some_and(|limit| self.blob_bytes > limit as u64)
        {
            return Err(invalid("graph blob limit exceeded"));
        }
        self.blobs.push(&serde_json::to_vec(&(id, length))?)
    }
}
