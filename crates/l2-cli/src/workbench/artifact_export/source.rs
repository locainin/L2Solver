//! A resident Case or a single validation unit projected from a sealed graph

use l2_workbench::evidence::{Blob, Case, EvidenceStatus, Node};
use std::{borrow::Cow, io};

pub trait ArtifactGraph {
    // Only this unit's structural evidence participates in validation
    fn nodes(&self) -> &[Node];
    fn node(&self, id: u64) -> Option<&Node>;
    fn blob(&self, id: &str) -> Option<&Blob>;
    // Only a successful lookup can establish the absence of a validation witness
    fn has_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
    ) -> io::Result<bool>;

    // Provenance may point outside the current validation unit
    fn resolve(&self, id: u64) -> io::Result<Option<Cow<'_, Node>>> {
        Ok(self.node(id).map(Cow::Borrowed))
    }
}

impl ArtifactGraph for Case {
    fn nodes(&self) -> &[Node] {
        self.nodes()
    }
    fn node(&self, id: u64) -> Option<&Node> {
        self.node(id)
    }
    fn blob(&self, id: &str) -> Option<&Blob> {
        self.blob(id)
    }
    fn has_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
    ) -> io::Result<bool> {
        Self::has_edge(self, from, to, relation, status).map_err(io::Error::other)
    }
}
