//! Contextual byte streams are linked to a decoder receipt, never packet offsets

use super::{Edge, EvidenceStatus, Index, Node, invalid, io};
use serde::{Deserialize, Serialize};

#[derive(Default)]
pub(super) struct Decoded {
    // The ordinary output and each contextual view must agree, including
    // when several alias inputs share one successful decoder execution
    receipts: Index<Option<String>>,
    outputs: Index<String>,
    views: Index<View>,
}

#[derive(Serialize, Deserialize)]
struct View {
    receipt: u64,
    pending_source: Option<u64>,
    digest: String,
    receipt_link: bool,
    produced: bool,
    required: bool,
}

fn completed(node: &Node) -> bool {
    ["operation_completed", "constraints_satisfied"]
        .iter()
        .all(|key| node.details.get(key).is_some_and(|value| value == true))
}

impl Decoded {
    pub(super) fn receipt(&mut self, node: &Node, length: Option<usize>) -> io::Result<()> {
        if completed(node) && length.is_some_and(|n| n != 0) {
            self.receipts.insert(node.id, None)?;
        }
        Ok(())
    }

    pub(super) fn output(
        &mut self,
        node: &Node,
        digest: &str,
        runs: &Index<(usize, String)>,
        frames: &Index<()>,
    ) -> io::Result<bool> {
        if !node.ranges.is_empty() {
            return Ok(false);
        }
        let field = |key: &str| node.details.get(key).and_then(serde_json::Value::as_u64);
        let (Some(source), Some(receipt)) = (
            field("source_input_node"),
            field("shared_transform_receipt"),
        ) else {
            if completed(node) {
                self.outputs.insert(node.id, digest.to_owned())?;
            }
            return Ok(false);
        };
        if !self.receipts.matches(receipt, |_| true)?
            || !(runs.matches(source, |_| true)? || frames.matches(source, |()| true)?)
        {
            return Ok(false);
        }
        self.views.insert(
            node.id,
            View {
                receipt,
                pending_source: Some(source),
                digest: digest.to_owned(),
                receipt_link: false,
                produced: false,
                required: false,
            },
        )?;
        Ok(true)
    }

    pub(super) fn require(&mut self, input: u64) -> io::Result<bool> {
        self.views.update(input, |view| {
            view.required = true;
            Ok(())
        })
    }

    pub(super) fn check_ranges(&self, node: &Node, input: u64) -> io::Result<()> {
        if !node.ranges.is_empty() && self.views.matches(input, |_| true)? {
            return Err(invalid("packet mapping claimed on decoded bytes"));
        }
        Ok(())
    }

    pub(super) fn produced(&mut self, edge: &Edge) -> io::Result<()> {
        if self.views.is_empty()
            || !matches!(
                edge.status,
                EvidenceStatus::Observed | EvidenceStatus::ConstraintSatisfied
            )
        {
            return Ok(());
        }
        if self.views.update(edge.to, |view| {
            view.produced |= view.receipt == edge.from && edge.status == EvidenceStatus::Observed;
            Ok(())
        })? {
            return Ok(());
        }
        if let Some(output) = self.outputs.remove(edge.to)? {
            self.receipts.update(edge.from, |digest| {
                if digest.replace(output).is_some() {
                    return Err(invalid("repeated decoder result"));
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    pub(super) fn derived(&mut self, edge: &Edge) -> io::Result<()> {
        if edge.status == EvidenceStatus::Observed {
            self.views.update(edge.from, |view| {
                if view.pending_source == Some(edge.to) {
                    view.pending_source = None;
                }
                view.receipt_link |= view.receipt == edge.to;
                Ok(())
            })?;
        }
        Ok(())
    }

    pub(super) fn finish(self) -> io::Result<()> {
        self.views.finish(|view| {
            if view.required
                && (view.pending_source.is_some()
                    || !view.receipt_link
                    || !view.produced
                    || !self
                        .receipts
                        .matches(view.receipt, |digest| digest.as_ref() == Some(&view.digest))?)
            {
                return Err(invalid("decoded stream differs from decoder evidence"));
            }
            Ok(())
        })
    }
}
