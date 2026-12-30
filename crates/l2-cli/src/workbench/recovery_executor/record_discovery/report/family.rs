//! Learn bounded message selectors before reusing strict record discovery

mod analyze;
mod propose;

pub(super) use analyze::{FamilySearchSummary, FamilySelection};

impl FamilySelection {
    pub(super) fn selector(&self) -> (l2_workbench::protocol::ByteRange, &[u8]) {
        (self.selector_range, &self.selector_value)
    }

    // Keep values unseen in training out of every known family
    pub(super) fn classify(&self, bytes: &[u8]) -> (bool, bool) {
        let Some(value) = bytes.get(self.selector_range.start..self.selector_range.end) else {
            return (false, false);
        };
        (
            value == self.selector_value,
            self.known_values.iter().any(|known| known == value),
        )
    }

    pub(super) const fn include_indexed(
        &mut self,
        selected: usize,
        excluded: usize,
        unknown: usize,
        complete: bool,
    ) {
        self.selected_frame_count += selected;
        self.excluded_frame_count += excluded;
        self.unassigned_frame_count += unknown;
        self.application_complete &= complete && unknown == 0;
    }
}
