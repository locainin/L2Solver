//! Bounded receipts for automatic checks of materialized variable-width intervals

use l2_workbench::{derivation::Recipe, recovery::regions::TransformRegionCoverage};
use serde::Serialize;
use std::collections::BTreeMap;

// Larger traces keep the existing coordinator and per-transform evidence path
const MAX_WITNESS_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) enum Disposition {
    Forwarded,
    Negative,
    Inconclusive { regions: usize, region_bytes: usize },
}

#[derive(Serialize)]
struct CheckedTransform {
    recipe: Recipe,
    output_hex: String,
    work_bytes: usize,
}

// Only direct children can enter this representation. If a child generates a
// new recipe, retain the entire tree through the ordinary recursive coordinator
#[derive(Default, Serialize)]
pub(in crate::workbench) struct FrameTrace {
    frame_index: usize,
    pub(in crate::workbench) region_coverage: TransformRegionCoverage,
    outputs: Vec<CheckedTransform>,
    #[serde(skip)]
    pub(in crate::workbench) compact: bool,
}

impl FrameTrace {
    pub(in crate::workbench) fn single_output(self) -> Option<(String, usize)> {
        let [only]: [CheckedTransform; 1] = self.outputs.try_into().ok()?;
        Some((only.output_hex, only.work_bytes))
    }

    pub(in crate::workbench) fn record(
        &mut self,
        recipe: Recipe,
        output: &[u8],
        work_bytes: usize,
    ) {
        self.outputs.push(CheckedTransform {
            recipe,
            output_hex: l2_core::hex::encode_hex(output),
            work_bytes,
        });
    }
}

// Automatic contextual checks can apply the same recipe to thousands of
// short frames. Keep one exact template and one ordered row per execution
#[derive(Default, Serialize)]
pub(in crate::workbench) struct CheckedRows {
    recipes: Vec<Recipe>,
    // (absolute ordinal, recipe index, output bytes as hex, charged work)
    rows: Vec<(usize, usize, String, usize)>,
    #[serde(skip)]
    index: BTreeMap<Vec<u8>, usize>,
    #[serde(skip)]
    encoded: usize,
}

impl CheckedRows {
    pub(in crate::workbench) const fn len(&self) -> usize {
        self.rows.len()
    }

    const fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(in crate::workbench) fn retain(
        &mut self,
        ordinal: usize,
        trace: &mut FrameTrace,
    ) -> serde_json::Result<bool> {
        // Charge the actual decimal widths, using the largest possible
        // recipe index for this batch. Every row is admitted atomically
        let mut bytes = self.encoded;
        let last = self.recipes.len() + trace.outputs.len();
        let mut keys = Vec::with_capacity(trace.outputs.len());
        for output in &trace.outputs {
            let recipe = serde_json::to_vec(&output.recipe)?;
            if !self.index.contains_key(&recipe) {
                bytes = bytes.saturating_add(recipe.len() + 1);
            }
            let row = (ordinal, last, &output.output_hex, output.work_bytes);
            bytes = bytes.saturating_add(serde_json::to_vec(&row)?.len() + 1);
            if bytes > MAX_WITNESS_BYTES - 64 {
                return Ok(false);
            }
            keys.push(recipe);
        }
        for (output, key) in trace.outputs.drain(..).zip(keys) {
            let slot = self.index.entry(key).or_insert_with(|| {
                let id = self.recipes.len();
                self.recipes.push(output.recipe);
                id
            });
            self.rows
                .push((ordinal, *slot, output.output_hex, output.work_bytes));
        }
        self.encoded = bytes;
        Ok(true)
    }
}

#[derive(Default, Serialize)]
pub(super) struct Summary {
    version: u8,
    content_negative: usize,
    inconclusive: usize,
    forwarded: usize,
    pub(super) work_bytes: usize,
}

// Frame dispositions are mirrored onto their mapped evidence nodes. The
// original receipt blob also retains admitted recipes and exact output bytes
#[derive(Default, Serialize)]
pub(in crate::workbench) struct ContentScreen {
    #[serde(flatten)]
    pub(super) summary: Summary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    checked_transforms: Vec<FrameTrace>,
    #[serde(skip_serializing_if = "CheckedRows::is_empty")]
    terminal_transforms: CheckedRows,
    #[serde(skip)]
    pub(super) children: Vec<Disposition>,
    #[serde(skip)]
    encoded: usize,
}

impl ContentScreen {
    pub(in crate::workbench) fn new(
        maximum: usize,
    ) -> Result<Self, std::collections::TryReserveError> {
        let mut result = Self::default();
        result.children.try_reserve_exact(maximum)?;
        result.summary.version = 1;
        Ok(result)
    }

    pub(in crate::workbench) fn push(
        &mut self,
        trace: Option<FrameTrace>,
    ) -> serde_json::Result<()> {
        let disposition = match trace {
            Some(trace) => self.retain(trace)?,
            None => Disposition::Forwarded,
        };
        match disposition {
            Disposition::Negative => self.summary.content_negative += 1,
            Disposition::Inconclusive { .. } => self.summary.inconclusive += 1,
            Disposition::Forwarded => self.summary.forwarded += 1,
        }
        self.children.push(disposition);
        Ok(())
    }

    fn retain(&mut self, mut trace: FrameTrace) -> serde_json::Result<Disposition> {
        let regions = trace.region_coverage.omissions.regions;
        let region_bytes = trace.region_coverage.omissions.region_bytes;
        let limited = regions != 0 || region_bytes != 0;
        if trace.compact {
            // Region limits are mirrored on the individual node. Keep the
            // admitted operations independently of a negative or partial result
            if !self
                .terminal_transforms
                .retain(self.children.len(), &mut trace)?
            {
                return Ok(Disposition::Forwarded);
            }
        } else if !trace.outputs.is_empty() || limited {
            trace.frame_index = self.children.len();
            let size = serde_json::to_vec(&trace)?.len() + 1;
            if size > MAX_WITNESS_BYTES - self.encoded {
                return Ok(Disposition::Forwarded);
            }
            self.encoded += size;
            self.checked_transforms.push(trace);
        }
        Ok(if limited {
            Disposition::Inconclusive {
                regions,
                region_bytes,
            }
        } else {
            Disposition::Negative
        })
    }
}
