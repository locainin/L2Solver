//! Recipe and coverage projection for frames that do not need a retained syntax report

use super::{
    ByteRange, DEFAULT_MAX_TRANSFORM_REGIONS_PER_INPUT, TransformRegionCoverage,
    TransformRegionLimits, TransformRegionOmissions, admit_bytes, scan_automatic_cues,
};
use crate::{
    derivation::{Operation, Recipe},
    recovery::proposals::{
        TransformAssessmentResult, TransformProposalBudget, TransformProposalDisposition,
        eligible_decisions,
    },
};
use std::convert::Infallible;

/// Ordered execution recipes and exact coverage for one whole input and its automatic regions
pub struct TransformScreen {
    /// Whole-input recipes followed by recipes in increasing source-range order
    pub recipes: Vec<Recipe>,
    /// Coverage of automatic region selection
    pub coverage: TransformRegionCoverage,
    /// Eligible unique recipes dropped by the per-pass candidate budget
    pub omitted_candidates: usize,
}

/// Project default transform discovery directly onto the inputs needed by a frame screener
///
/// The candidate budget applies independently to each pass. The report budget only
/// governs assessment retention, so it has no effect on this transient projection
#[must_use]
pub fn screen_transform_recipes(input: &[u8], budget: TransformProposalBudget) -> TransformScreen {
    let mut screen = TransformScreen {
        recipes: Vec::new(),
        omitted_candidates: 0,
        coverage: TransformRegionCoverage {
            examined_bytes: input.len(),
            complete: true,
            omissions: TransformRegionOmissions::default(),
        },
    };
    // No supported encoding or compression header fits into a single byte
    if input.len() < 2 {
        return screen;
    }
    screen.append(input, None, budget);
    let limits = TransformRegionLimits::for_input(input.len());
    let mut ranges = [ByteRange { start: 0, end: 0 }; DEFAULT_MAX_TRANSFORM_REGIONS_PER_INPUT];
    let mut count = 0;
    let omissions = &mut screen.coverage.omissions;
    let Ok(incomplete) = scan_automatic_cues(input, input.len(), |range, _| {
        // Automatic cues arrive in increasing end-offset order. Only the
        // previous retained encoding run can coincide with a delimiter cue
        if count != 0 && ranges.get(count - 1) == Some(&range) {
            return Ok::<_, Infallible>(());
        }
        if let Some(slot) = ranges.get_mut(count) {
            *slot = range;
            count += 1;
        } else {
            omissions.regions = omissions.regions.saturating_add(1);
        }
        Ok(())
    });
    omissions.incomplete_regions = incomplete;
    let retained = ranges.split_at_mut(count).0;
    retained.sort_unstable();
    let mut retained_bytes = 0;
    for &range in retained.iter() {
        if admit_bytes(
            range,
            limits,
            &mut retained_bytes,
            &mut screen.coverage.omissions,
        ) && let Some(bytes) = input.get(range.start..range.end)
        {
            screen.append(bytes, Some(range), budget);
        }
    }
    screen.coverage.complete = screen.coverage.omissions == TransformRegionOmissions::default();
    screen
}

impl TransformScreen {
    fn append(&mut self, input: &[u8], range: Option<ByteRange>, budget: TransformProposalBudget) {
        let Some(decisions) = eligible_decisions(input, budget.max_candidates) else {
            return;
        };
        for decision in decisions {
            let TransformAssessmentResult::Eligible { disposition, .. } = decision.result else {
                continue;
            };
            match disposition {
                TransformProposalDisposition::Proposed => {
                    let steps = if let Some(range) = range {
                        vec![
                            Operation::Slice {
                                start: range.start,
                                length: Some(range.end - range.start),
                            },
                            decision.operation,
                        ]
                    } else {
                        vec![decision.operation]
                    };
                    self.recipes.push(Recipe {
                        steps,
                        constraints: Vec::new(),
                    });
                }
                TransformProposalDisposition::OmittedByCandidateBudget => {
                    self.omitted_candidates += 1;
                }
                TransformProposalDisposition::AliasOf { .. } => {}
            }
        }
    }
}
