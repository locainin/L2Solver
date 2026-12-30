//! The two publication passes borrow a Case or page a pinned SQLite snapshot

use super::{
    canonical::Metadata,
    format::{Counts, PAGE},
};
use crate::evidence::{
    Case, DiskGraph, GraphRead, MAX_SOURCES, Node, RetainedEdge, SCHEMA_VERSION, Source,
};
use serde::{
    Serialize,
    ser::{Error, SerializeSeq},
};
use std::{borrow::Cow, io};

#[derive(Clone, Copy)]
pub(super) enum View<'a> {
    Memory(&'a Case),
    Disk(&'a DiskGraph),
}

impl<'a> View<'a> {
    pub(super) fn header(self, blob_limit: Option<usize>) -> io::Result<(Counts, Metadata)> {
        match self {
            Self::Memory(case) => Ok((
                Counts {
                    sources: case.sources().len(),
                    blobs: case.blobs().len(),
                    nodes: case.nodes().len(),
                    edges: case.edge_count(),
                    limitations: case.limitations().len(),
                },
                Metadata::of(case),
            )),
            Self::Disk(graph) => {
                let meta = graph.metadata()?;
                let count = |value| usize::try_from(value).map_err(io::Error::other);
                let counts = Counts {
                    sources: count(meta.sources)?,
                    blobs: count(meta.blobs)?,
                    nodes: count(meta.nodes)?,
                    edges: count(meta.edges)?,
                    limitations: count(meta.limitations)?,
                };
                // Source references stay resident. The blob index spills independently
                if counts.sources > MAX_SOURCES {
                    return Err(io::Error::other(
                        "published reference table exceeds its limit",
                    ));
                }
                Ok((
                    counts,
                    Metadata {
                        schema_version: SCHEMA_VERSION,
                        collection_complete: meta.collection_complete,
                        blob_byte_limit: blob_limit,
                    },
                ))
            }
        }
    }

    pub(super) fn nodes(self) -> impl Iterator<Item = Page<'a, Node>> {
        self.pages(Case::nodes, |graph, after| graph.node_page(after, PAGE))
    }

    pub(super) fn edges(self) -> impl Iterator<Item = Page<'a, RetainedEdge>> {
        match self {
            Self::Memory(case) => case.edge_pages(0, None),
            Self::Disk(graph) => graph.edge_pages(0, None),
        }
    }

    pub(super) fn sources(self) -> impl Iterator<Item = Page<'a, Source>> {
        self.pages(Case::sources, |graph, after| {
            Ok(graph
                .source_page(after, PAGE)?
                .into_iter()
                .map(|(_, source)| source)
                .collect())
        })
    }

    pub(super) fn limitations(self) -> impl Iterator<Item = Page<'a, String>> {
        self.pages(Case::limitations, |graph, after| {
            Ok(graph
                .limitation_page(after, PAGE)?
                .into_iter()
                .map(|(_, text)| text)
                .collect())
        })
    }

    pub(super) fn source_position(self, id: &str) -> io::Result<usize> {
        match self {
            Self::Memory(case) => case
                .source_position(id)
                .ok_or_else(|| io::Error::other("missing evidence source")),
            Self::Disk(graph) => graph.source_position(id),
        }
    }

    pub(super) fn blob_position(self, id: &str) -> io::Result<usize> {
        match self {
            Self::Memory(case) => case
                .blob_position(id)
                .ok_or_else(|| io::Error::other("missing node blob")),
            Self::Disk(graph) => graph.blob_position(id),
        }
    }

    fn pages<T: Clone + 'a>(
        self,
        resident: fn(&Case) -> &[T],
        read: impl Fn(&DiskGraph, u64) -> io::Result<Vec<T>> + 'a,
    ) -> impl Iterator<Item = Page<'a, T>> {
        // Short pages are legal. Verified sections have dense one-based ordinals
        let mut cursor = 0;
        std::iter::from_fn(move || {
            let page = match self {
                Self::Memory(case) => {
                    let rest = resident(case).get(cursor..)?;
                    Cow::Borrowed(rest.get(..PAGE).unwrap_or(rest))
                }
                Self::Disk(graph) => match read(graph, cursor as u64) {
                    Ok(items) => Cow::Owned(items),
                    Err(error) => return Some(Err(error)),
                },
            };
            if page.is_empty() {
                return None;
            }
            cursor += page.len();
            Some(Ok(page))
        })
    }
}

type Page<'a, T> = io::Result<Cow<'a, [T]>>;

// Page boundaries never enter the canonical Case identity
pub(super) struct Section<F>(pub(super) F);

impl<'a, T, I, F> Serialize for Section<F>
where
    T: Clone + Serialize + 'a,
    I: Iterator<Item = Page<'a, T>>,
    F: Fn() -> I,
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        for page in (self.0)() {
            for item in page.map_err(S::Error::custom)?.iter() {
                seq.serialize_element(item)?;
            }
        }
        seq.end()
    }
}
