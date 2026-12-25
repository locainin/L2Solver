use super::{MAX_DETAILED_SPANS, Observation, RangeReport, Span, SpanStatus};

#[derive(Clone, Copy, Default)]
pub(super) struct Position(u16);

impl Position {
    const OBSERVED_BIT: u16 = 0x0100;
    const CONFLICT_BIT: u16 = 0x0200;

    fn observe(&mut self, byte: u8) {
        if self.0 & Self::OBSERVED_BIT != 0 {
            if (self.0 & 0x00ff) != u16::from(byte) {
                self.0 |= Self::CONFLICT_BIT;
            }
        } else {
            self.0 = Self::OBSERVED_BIT | u16::from(byte);
        }
    }

    const fn is_conflict(self) -> bool {
        self.0 & Self::CONFLICT_BIT != 0
    }

    const fn is_observed(self) -> bool {
        self.0 & Self::OBSERVED_BIT != 0
    }

    const fn byte(self) -> u8 {
        let [low, _] = self.0.to_le_bytes();
        low
    }

    const fn status(self) -> SpanStatus {
        if self.is_conflict() {
            SpanStatus::Conflict
        } else if self.is_observed() {
            SpanStatus::Observed
        } else {
            SpanStatus::Gap
        }
    }
}

pub(super) fn finish<const ADMITTED: bool>(
    start_sequence: u32,
    length: usize,
    observations: Vec<Observation>,
    omitted_observations: u64,
    omitted_coverage: &[bool],
) -> RangeReport {
    let mut positions = Vec::new();
    if positions.try_reserve_exact(length).is_err() {
        return RangeReport {
            start_sequence,
            length,
            observed_bytes: 0,
            missing_bytes: length,
            conflicting_bytes: 0,
            omitted_bytes: length,
            omitted_observations: omitted_observations.saturating_add(1),
            observations,
            spans: if length == 0 {
                Vec::new()
            } else {
                vec![Span {
                    offset: 0,
                    length,
                    status: SpanStatus::Omitted,
                    omitted_observation: true,
                    bytes: None,
                }]
            },
        };
    }
    positions.resize(length, Position::default());
    for observation in &observations {
        for (position, &byte) in positions
            .iter_mut()
            .skip(observation.range_offset)
            .zip(&observation.bytes)
        {
            // A conflict stays a conflict even when later packets repeat the first value
            position.observe(byte);
        }
    }
    let mut report = RangeReport {
        start_sequence,
        length,
        observed_bytes: 0,
        missing_bytes: 0,
        conflicting_bytes: 0,
        omitted_bytes: 0,
        omitted_observations,
        observations,
        spans: Vec::new(),
    };
    let count = positions.len().min(omitted_coverage.len());
    let mut offset = 0_usize;
    while offset < count {
        let (Some(&first_position), Some(&omitted)) =
            (positions.get(offset), omitted_coverage.get(offset))
        else {
            break;
        };
        if report.spans.len() == MAX_DETAILED_SPANS {
            finish_omitted_tail::<ADMITTED>(&positions, offset, count, &mut report);
            break;
        }
        let status = first_position.status();
        let mut end = offset + 1;
        while end < count
            && let (Some(&next_position), Some(&next_omitted)) =
                (positions.get(end), omitted_coverage.get(end))
            && next_position.status() == status
            && next_omitted == omitted
        {
            end += 1;
        }
        let run_len = end - offset;
        account_status_run(status, omitted, run_len, &mut report);
        push_detailed_span::<ADMITTED>(&positions, offset, end, status, omitted, &mut report.spans);
        offset = end;
    }
    report
}

const fn account_status_run(
    status: SpanStatus,
    omitted: bool,
    run_len: usize,
    report: &mut RangeReport,
) {
    match status {
        SpanStatus::Conflict => report.conflicting_bytes += run_len,
        SpanStatus::Observed => report.observed_bytes += run_len,
        SpanStatus::Gap | SpanStatus::Omitted => report.missing_bytes += run_len,
    }
    if omitted {
        report.omitted_bytes += run_len;
    }
}

fn push_detailed_span<const ADMITTED: bool>(
    positions: &[Position],
    start: usize,
    end: usize,
    status: SpanStatus,
    omitted: bool,
    spans: &mut Vec<Span>,
) {
    if ADMITTED {
        super::memory::reserve_next(spans);
    }
    let run_len = end - start;
    let bytes = if status == SpanStatus::Observed {
        let mut values = Vec::with_capacity(run_len);
        if let Some(slice) = positions.get(start..end) {
            values.extend(slice.iter().map(|position| position.byte()));
        }
        Some(values)
    } else {
        None
    };
    spans.push(Span {
        offset: start,
        length: run_len,
        status,
        omitted_observation: omitted,
        bytes,
    });
}

fn finish_omitted_tail<const ADMITTED: bool>(
    positions: &[Position],
    start: usize,
    end: usize,
    report: &mut RangeReport,
) {
    if let Some(tail) = positions.get(start..end) {
        for &position in tail {
            if position.is_conflict() {
                report.conflicting_bytes += 1;
            } else if position.is_observed() {
                report.observed_bytes += 1;
            } else {
                report.missing_bytes += 1;
            }
        }
    }
    let tail_len = end - start;
    report.omitted_bytes += tail_len;
    if ADMITTED {
        super::memory::reserve_next(&mut report.spans);
    }
    report.spans.push(Span {
        offset: start,
        length: tail_len,
        status: SpanStatus::Omitted,
        omitted_observation: true,
        bytes: None,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_handles_position_allocation_failure_without_aborting() {
        let length = usize::MAX / 2;
        let report = finish::<false>(100, length, Vec::new(), 0, &[]);
        assert_eq!(report.start_sequence, 100);
        assert_eq!(report.length, length);
        assert_eq!(report.observed_bytes, 0);
        assert_eq!(report.missing_bytes, length);
        assert_eq!(report.omitted_bytes, length);
        assert_eq!(report.omitted_observations, 1);
        assert!(!report.has_unique_coverage());
        assert_eq!(report.spans.len(), 1);
        assert_eq!(
            report
                .spans
                .first()
                .map(|span| (span.status, span.omitted_observation, span.length)),
            Some((SpanStatus::Omitted, true, length))
        );
    }
}
