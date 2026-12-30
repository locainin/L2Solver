//! Compact proofs for direct transforms that cannot yield contextual records

use super::{PAGE_BYTES, RecoveryExecutionError, RecoveryStage};
use l2_workbench::derivation::Recipe;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Witnesses {
    // This map belongs to one exact input, framing rule and source session
    // None means two retained siblings ended with different bytes
    endings: BTreeMap<Vec<u8>, Option<u8>>,
}

pub(super) fn encoding(error: serde_json::Error) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::MaterializeFraming,
        source: Box::new(error),
    }
}

impl Witnesses {
    pub(super) fn terminal(
        &mut self,
        recipe: &Recipe,
        fixed_width: Option<usize>,
        bytes: &[u8],
    ) -> Result<bool, RecoveryExecutionError> {
        let Some(maximum) = super::geometry::maximum_output(recipe, fixed_width) else {
            return Ok(false);
        };
        if bytes.len() > maximum {
            return Ok(false);
        }
        if maximum <= 2 {
            // Automatic learning also reserves one payload byte. The bound
            // must cover every sibling, including held-out sessions
            return Ok(true);
        }
        if maximum > 5
            || !matches!(bytes.len(), 3 | 5)
            || bytes.iter().any(|b| usize::from(*b) <= bytes.len())
        {
            return Ok(false);
        }
        // Discovery requires two fixed tiles. No width >1 that tiles this
        // prime-sized run can appear in a cohort bounded to five bytes.
        // Every possible prefix value exceeds the entire run. A peer-inferred
        // delimiter must terminate every run, including these witnesses
        let key = serde_json::to_vec(recipe).map_err(encoding)?;
        let last = bytes.last().copied();
        if let Some(ending) = self.endings.get_mut(&key) {
            if ending.is_none() {
                return Ok(true);
            }
            if last != *ending {
                *ending = None;
            }
        } else if self.endings.len() < PAGE_BYTES {
            self.endings.insert(key, last);
        }
        // Retain both falsifying witnesses through ordinary discovery
        Ok(false)
    }
}
