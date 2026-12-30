//! Reconcile paged parse receipts against ordered physical evidence links

use super::{Edge, EvidenceStatus, Index, Projection, invalid};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
pub(super) enum Coverage {
    Single {
        version: u8,
        run_node: u64,
        first_frame: usize,
        end_frame: usize,
        selected: u64,
        rejected: u64,
        pages: u64,
    },
    Multiple {
        version: u8,
        sources: u64,
        origins_sha256: String,
        selected: u64,
        rejected: u64,
        pages: u64,
    },
}

#[derive(Serialize, Deserialize)]
pub(super) enum Assembly {
    Single {
        origin: Option<u64>,
        rejection: Option<u64>,
    },
    Multiple {
        sources: u64,
        selected: u64,
        pages: u64,
        rejected: u64,
        minimum: u64,
        maximum: u64,
        pending: Option<u64>,
        expected: String,
        observed: String,
    },
}

impl Coverage {
    pub(super) fn validate(
        self,
        input: Option<u64>,
        count: u64,
        failures: Option<u64>,
        runs: &Index<Projection>,
    ) -> io::Result<(u64, Assembly)> {
        match self {
            Self::Single {
                version: 1,
                run_node,
                first_frame: 0,
                end_frame,
                selected,
                rejected,
                pages,
            } if input == Some(run_node)
                && count == selected
                && failures == Some(rejected)
                && runs.matches(run_node, |run| {
                    (end_frame, Some(pages), Some(selected))
                        == (
                            run.frame_count,
                            u64::try_from(run.pages).ok(),
                            u64::try_from(run.selected).ok(),
                        )
                })? =>
            {
                Ok((
                    pages,
                    Assembly::Single {
                        origin: Some(run_node),
                        rejection: (rejected > 0).then_some(run_node),
                    },
                ))
            }
            Self::Multiple {
                version: 2,
                sources,
                origins_sha256,
                selected,
                rejected,
                pages,
            } if input.is_none()
                && (2..=selected).contains(&sources)
                && count == selected
                && failures == Some(rejected)
                && pages > 0
                && origins_sha256.len() == 64 =>
            {
                Ok((
                    pages,
                    Assembly::Multiple {
                        sources,
                        selected,
                        pages,
                        rejected,
                        minimum: 0,
                        maximum: 0,
                        pending: None,
                        expected: origins_sha256,
                        observed: String::new(),
                    },
                ))
            }
            _ => Err(invalid(
                "record parse coverage differs from the selected run",
            )),
        }
    }
}

impl Assembly {
    pub(super) fn reject(&mut self, edge: &Edge) -> io::Result<()> {
        if edge.status == EvidenceStatus::ConstraintFailed {
            match self {
                Self::Single { rejection, .. } if *rejection == Some(edge.from) => {
                    *rejection = None;
                    return Ok(());
                }
                Self::Multiple { pending, .. } if pending.is_none() => {
                    *pending = Some(edge.from);
                    return Ok(());
                }
                _ => {}
            }
        }
        Err(invalid("incorrect paged record rejection origin"))
    }

    pub(super) fn observe(
        &mut self,
        edge: &Edge,
        runs: &Index<Projection>,
        frames: &Index<()>,
    ) -> io::Result<()> {
        if edge.status != EvidenceStatus::Observed {
            return Err(invalid("incorrect paged record assembly status"));
        }
        match self {
            Self::Single { origin, .. } => {
                if origin.take() != Some(edge.to) {
                    return Err(invalid("incorrect paged record assembly origin"));
                }
            }
            Self::Multiple {
                sources,
                selected,
                pages,
                pending,
                observed,
                minimum,
                maximum,
                ..
            } => {
                let id = edge.to;
                let mut projection = None;
                if !runs.matches(id, |run| {
                    projection = Some((run.selected, run.pages));
                    true
                })? && !frames.matches(id, |()| true)?
                {
                    return Err(invalid("unknown record input source"));
                }
                let (count, parts) = projection.unwrap_or((1, 0));
                let count = u64::try_from(count)
                    .map_err(|_| invalid("record occurrence count overflow"))?;
                let parts =
                    u64::try_from(parts).map_err(|_| invalid("record page count overflow"))?;
                *sources = sources
                    .checked_sub(1)
                    .ok_or_else(|| invalid("excess record source"))?;
                *selected = selected
                    .checked_sub(count)
                    .ok_or_else(|| invalid("excess record occurrences"))?;
                *pages = pages
                    .checked_sub(parts)
                    .ok_or_else(|| invalid("excess record pages"))?;
                // A rejection is tied to the immediately following physical input
                // Its retained count must fit the sum of actual rejected selections
                let rejected = pending.is_some();
                if let Some(origin) = pending.take() {
                    if origin != id {
                        return Err(invalid("incorrect rejected source"));
                    }
                    *minimum += 1;
                    *maximum += count;
                }
                *observed = crate::recovery_ledger::record_origin(observed, id, rejected);
            }
        }
        Ok(())
    }

    pub(super) fn finish(self) -> io::Result<()> {
        match self {
            Self::Single {
                origin: None,
                rejection: None,
            } => Ok(()),
            Self::Multiple {
                sources: 0,
                selected: 0,
                pages: 0,
                pending: None,
                expected,
                observed,
                minimum,
                maximum,
                rejected,
            } if expected == observed && (minimum..=maximum).contains(&rejected) => Ok(()),
            _ => Err(invalid("unlinked or inconsistent record assembly")),
        }
    }
}
