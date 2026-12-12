use memchr::{memchr, memchr_iter, memmem::Finder};
use std::cell::OnceCell;

#[cfg(test)]
#[path = "../../../tests/endpoint/trace_match/bytes.rs"]
mod tests;

#[derive(Default)]
pub(super) struct MatchSummary {
    pub(super) count: u64,
    pub(super) first: usize,
}

pub(super) struct ByteMatcher<'a> {
    needle: &'a [u8],
    finder: OnceCell<Finder<'a>>,
    prefix: OnceCell<Option<Vec<u32>>>,
}

impl<'a> ByteMatcher<'a> {
    pub(super) const fn new(needle: &'a [u8]) -> Self {
        Self {
            needle,
            finder: OnceCell::new(),
            prefix: OnceCell::new(),
        }
    }

    pub(super) fn summary(&self, haystack: &[u8]) -> MatchSummary {
        if haystack.len() < self.needle.len() {
            return MatchSummary::default();
        }
        let Some(&first_byte) = self.needle.first() else {
            return MatchSummary::default();
        };
        if self.needle.len() == 1 {
            let mut matches = memchr_iter(first_byte, haystack);
            let Some(first) = matches.next() else {
                return MatchSummary::default();
            };
            // Continue from the first hit to avoid scanning the same bytes again
            return MatchSummary {
                count: u64::try_from(matches.count())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
                first,
            };
        }
        let finder = self.finder();
        // Two finder probes keep absent and unique patterns allocation-free
        let Some(first) = finder.find(haystack) else {
            return MatchSummary::default();
        };
        let second_start = first + 1;
        let second_haystack = haystack.get(second_start..).unwrap_or_default();
        let Some(second_relative) = finder.find(second_haystack) else {
            return MatchSummary { count: 1, first };
        };
        let second = second_start + second_relative;
        // The next start preserves overlaps without counting the second match twice
        let remaining_start = second + 1;
        let remaining = haystack.get(remaining_start..).unwrap_or_default();
        MatchSummary {
            count: self.count_overlapping(remaining).saturating_add(2),
            first,
        }
    }

    fn count_overlapping(&self, haystack: &[u8]) -> u64 {
        if haystack.len() < self.needle.len() {
            return 0;
        }
        let Some(prefix) = self
            .prefix
            .get_or_init(|| prefix_table(self.needle))
            .as_deref()
        else {
            // Allocation pressure falls back to the exact legacy overlap count
            return u64::try_from(
                haystack
                    .windows(self.needle.len())
                    .filter(|window| *window == self.needle)
                    .count(),
            )
            .unwrap_or(u64::MAX);
        };
        let mut matched = 0_usize;
        let mut count = 0_u64;
        for byte in haystack {
            while matched > 0 && self.needle.get(matched) != Some(byte) {
                matched = prefix_value(prefix, matched - 1);
            }
            if self.needle.get(matched) == Some(byte) {
                matched += 1;
            }
            if matched == self.needle.len() {
                count = count.saturating_add(1);
                matched = prefix_value(prefix, matched - 1);
            }
        }
        count
    }

    pub(super) fn contains(&self, haystack: &[u8]) -> bool {
        if haystack.len() < self.needle.len() {
            return false;
        }
        match self.needle {
            [byte] => memchr(*byte, haystack).is_some(),
            [] => false,
            _ => self.finder().find(haystack).is_some(),
        }
    }

    fn finder(&self) -> &Finder<'a> {
        self.finder.get_or_init(|| Finder::new(self.needle))
    }
}

fn prefix_table(needle: &[u8]) -> Option<Vec<u32>> {
    u32::try_from(needle.len()).ok()?;
    let mut prefix = Vec::new();
    prefix.try_reserve_exact(needle.len()).ok()?;
    prefix.resize(needle.len(), 0_u32);
    let mut matched = 0_usize;
    for index in 1..needle.len() {
        while matched > 0 && needle.get(matched) != needle.get(index) {
            matched = usize::try_from(*prefix.get(matched - 1)?).ok()?;
        }
        if needle.get(matched) == needle.get(index) {
            matched += 1;
        }
        *prefix.get_mut(index)? = u32::try_from(matched).ok()?;
    }
    Some(prefix)
}

fn prefix_value(prefix: &[u32], index: usize) -> usize {
    prefix
        .get(index)
        .and_then(|value| usize::try_from(*value).ok())
        .unwrap_or_default()
}
