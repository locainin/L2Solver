//! Ordered scans of a frozen relationship prefix with zero-copy resident pages

use super::{DiskGraph, EdgeFilter, GraphRead, Io, PAGE, invalid};
use crate::evidence::{Case, RetainedEdge, case::EdgeRows};
use std::{borrow::Cow, io::Result, ops::Range};

enum Source<'a> {
    Active(&'a EdgeRows),
    Stored(&'a DiskGraph),
}

/// Read at most 1,024 relationships per page in canonical insertion order
///
/// The cursor counts logical relationships, including repetitions within a group.
/// Invalid bounds, storage failures and ordinal gaps yield one error then terminate
pub struct EdgePages<'a> {
    source: Source<'a>,
    remaining: Option<Result<Range<usize>>>,
}

impl Case {
    /// Exact logical relationship count including duplicates
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Read relationships after a processed prefix through an optional end count
    #[must_use]
    pub fn edge_pages(&self, after: usize, through: Option<usize>) -> EdgePages<'_> {
        EdgePages::new(Source::Active(&self.edges), after, through)
    }
}

impl DiskGraph {
    /// Page a pinned relationship prefix with the same cursor contract as [`Case::edge_pages`]
    #[must_use]
    pub fn edge_pages(&self, after: usize, through: Option<usize>) -> EdgePages<'_> {
        EdgePages::new(Source::Stored(self), after, through)
    }

    // The caller already admitted its output buffer. Keep the SQLite read bounded
    // even when an explicit full materialization spans many stored pages
    pub(in crate::evidence) fn read_relationships(
        &self,
        mut span: Range<usize>,
        out: &mut Vec<RetainedEdge>,
    ) -> Result<()> {
        while !span.is_empty() {
            let count = span.len().min(PAGE);
            let rows = self.edge_page(EdgeFilter::All, span.start as u64, count)?;
            if rows.len() != count {
                return Err(invalid("stored relationship prefix is truncated"));
            }
            for (ordinal, edge) in rows {
                span.start += 1;
                if ordinal != span.start as u64 {
                    return Err(invalid("stored relationship ordinals are discontinuous"));
                }
                out.push(RetainedEdge::from(edge));
            }
        }
        Ok(())
    }
}

impl<'a> EdgePages<'a> {
    pub(in crate::evidence) fn prefix(rows: &'a EdgeRows, end: usize) -> Self {
        Self::new(Source::Active(rows), 0, Some(end))
    }

    fn new(source: Source<'a>, after: usize, through: Option<usize>) -> Self {
        let count = match source {
            Source::Active(rows) => Ok(rows.len()),
            Source::Stored(graph) => graph
                .metadata()
                .and_then(|meta| usize::try_from(meta.edges).io()),
        };
        let remaining = count.and_then(|count| {
            let end = through.unwrap_or(count);
            if after > end || end > count {
                return Err(invalid("relationship cursor exceeds its frozen prefix"));
            }
            Ok(after..end)
        });
        Self {
            source,
            remaining: Some(remaining),
        }
    }

    fn read(&self, span: Range<usize>) -> Result<Cow<'a, [RetainedEdge]>> {
        match self.source {
            Source::Active(rows) => rows.read(span).io(),
            Source::Stored(graph) => {
                let mut page = Vec::new();
                page.try_reserve_exact(span.len()).io()?;
                graph.read_relationships(span, &mut page)?;
                Ok(Cow::Owned(page))
            }
        }
    }
}

impl<'a> Iterator for EdgePages<'a> {
    type Item = Result<Cow<'a, [RetainedEdge]>>;

    fn next(&mut self) -> Option<Self::Item> {
        let span = match self.remaining.take()? {
            Ok(span) => span,
            Err(error) => return Some(Err(error)),
        };
        if span.is_empty() {
            return None;
        }
        let end = span.start.saturating_add(PAGE).min(span.end);
        let page = self.read(span.start..end);
        if page.is_ok() {
            self.remaining = Some(Ok(end..span.end));
        }
        Some(page)
    }
}
