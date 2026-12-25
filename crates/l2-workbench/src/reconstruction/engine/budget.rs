use crate::reconstruction::{Coverage, Endpoint, Origin};
use l2_audit::ForensicScope;
use l2_discovery::TransportHeader;
use std::{error::Error, fmt};

#[derive(Debug)]
pub struct ReconstructionError(pub(in crate::reconstruction) &'static str);

impl fmt::Display for ReconstructionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl Error for ReconstructionError {}

pub(in crate::reconstruction) struct Transport {
    pub(in crate::reconstruction) scope: ForensicScope,
    pub(in crate::reconstruction) source: Endpoint,
    pub(in crate::reconstruction) destination: Endpoint,
    pub(in crate::reconstruction) packet: u32,
    pub(in crate::reconstruction) header: TransportHeader,
    pub(in crate::reconstruction) bytes: Vec<u8>,
    pub(in crate::reconstruction) missing_bytes: usize,
    pub(in crate::reconstruction) origins: Vec<Origin>,
    pub(in crate::reconstruction) trailing_bytes: Vec<u8>,
    pub(in crate::reconstruction) trailing_origins: Vec<Origin>,
    pub(in crate::reconstruction) fragment_candidate: Option<usize>,
}

impl Transport {
    pub(in crate::reconstruction) const fn declared_payload_len(&self) -> usize {
        self.bytes.len() + self.missing_bytes
    }
}

pub(in crate::reconstruction) struct SequenceBudget {
    pub(in crate::reconstruction) remaining: usize,
    pub(in crate::reconstruction) omitted: usize,
    pub(in crate::reconstruction) unmeasured_omitted_ranges: usize,
    pub(in crate::reconstruction) omitted_tcp_bytes: u64,
    pub(in crate::reconstruction) omitted_tcp_observations: u64,
    pub(in crate::reconstruction) omitted_fragment_bytes: u64,
    pub(in crate::reconstruction) omitted_fragment_observations: u64,
    pub(in crate::reconstruction) range_observations: usize,
    pub(in crate::reconstruction) range_retained_bytes: usize,
    pub(in crate::reconstruction) memory: Option<crate::job::MemoryLease>,
    pub(in crate::reconstruction) memory_before: u64,
}

#[derive(Clone, Copy)]
pub(in crate::reconstruction) enum RangeKind {
    Tcp,
    Fragment,
}

impl SequenceBudget {
    pub(in crate::reconstruction) fn range(
        &self,
        start: u32,
        length: usize,
        observations: usize,
        kind: RangeKind,
    ) -> Result<crate::tcp_range::TcpRange, ReconstructionError> {
        let (invalid, allocation) = match kind {
            RangeKind::Tcp => (
                "invalid TCP episode range",
                "TCP observation allocation failed",
            ),
            RangeKind::Fragment => (
                "invalid fragment candidate range",
                "fragment observation allocation failed",
            ),
        };
        let mut range = crate::tcp_range::TcpRange::new_with_limits(
            start,
            length,
            self.range_observations,
            self.range_retained_bytes,
        )
        .map_err(|_| ReconstructionError(invalid))?;
        if self.memory.is_some() {
            range
                .admit_observations(observations)
                .map_err(|_| ReconstructionError(allocation))?;
        }
        Ok(range)
    }

    pub(in crate::reconstruction) fn retain_coverage(
        &mut self,
        coverage: Coverage,
        kind: RangeKind,
    ) -> Result<Coverage, ReconstructionError> {
        if let Some(memory) = &mut self.memory {
            let spans = coverage
                .spans
                .capacity()
                .checked_mul(std::mem::size_of::<crate::tcp_range::Span>())
                .and_then(|bytes| {
                    coverage.spans.iter().try_fold(bytes, |total, span| {
                        total.checked_add(span.bytes.as_ref().map_or(0, Vec::capacity))
                    })
                })
                .and_then(|bytes| u64::try_from(bytes).ok())
                .and_then(|bytes| self.memory_before.checked_add(bytes))
                .ok_or(ReconstructionError("reconstruction range memory overflow"))?;
            memory.try_resize(spans).map_err(|_| {
                ReconstructionError("reconstruction range memory accounting failed")
            })?;
        }
        // Any unavailable observation or span also limits the whole investigation
        if coverage.omitted_observations != 0 || coverage.omitted_bytes != 0 {
            self.record_omitted_range()?;
        }
        let omitted_bytes = u64::try_from(coverage.omitted_bytes)
            .map_err(|_| ReconstructionError("omitted range bytes exceed the report counter"))?;
        match kind {
            RangeKind::Tcp => {
                self.omitted_tcp_bytes = add_report_count(self.omitted_tcp_bytes, omitted_bytes)?;
                self.omitted_tcp_observations =
                    add_report_count(self.omitted_tcp_observations, coverage.omitted_observations)?;
            }
            RangeKind::Fragment => {
                self.omitted_fragment_bytes =
                    add_report_count(self.omitted_fragment_bytes, omitted_bytes)?;
                self.omitted_fragment_observations = add_report_count(
                    self.omitted_fragment_observations,
                    coverage.omitted_observations,
                )?;
            }
        }
        Ok(coverage)
    }

    pub(in crate::reconstruction) fn reserve(
        &mut self,
        length: usize,
        kind: RangeKind,
        input_bytes: usize,
        observations: usize,
    ) -> Result<bool, ReconstructionError> {
        let memory_fits = if length <= self.remaining {
            if let Some(memory) = &mut self.memory {
                self.memory_before = memory.bytes();
                let additional = crate::tcp_range::range_memory_bound(
                    length,
                    input_bytes.min(self.range_retained_bytes),
                    observations.min(self.range_observations),
                )
                .ok_or(ReconstructionError("reconstruction range memory overflow"))?;
                let requested = self
                    .memory_before
                    .checked_add(additional)
                    .ok_or(ReconstructionError("reconstruction range memory overflow"))?;
                match memory.try_resize(requested) {
                    Ok(()) => true,
                    Err(crate::job::MemoryError::Limit { .. }) => false,
                    Err(_) => {
                        return Err(ReconstructionError(
                            "reconstruction range memory admission failed",
                        ));
                    }
                }
            } else {
                true
            }
        } else {
            false
        };
        if memory_fits {
            self.remaining -= length;
            return Ok(true);
        }
        self.record_omitted_range()?;
        self.unmeasured_omitted_ranges = self
            .unmeasured_omitted_ranges
            .checked_add(1)
            .ok_or(ReconstructionError("unmeasured range count overflow"))?;
        let omitted_bytes = u64::try_from(length)
            .map_err(|_| ReconstructionError("omitted range extent exceeds the report counter"))?;
        match kind {
            RangeKind::Tcp => {
                self.omitted_tcp_bytes = add_report_count(self.omitted_tcp_bytes, omitted_bytes)?;
            }
            RangeKind::Fragment => {
                self.omitted_fragment_bytes =
                    add_report_count(self.omitted_fragment_bytes, omitted_bytes)?;
            }
        }
        Ok(false)
    }

    fn record_omitted_range(&mut self) -> Result<(), ReconstructionError> {
        self.omitted = self
            .omitted
            .checked_add(1)
            .ok_or(ReconstructionError("omitted range count overflow"))?;
        Ok(())
    }
}

fn add_report_count(total: u64, next: u64) -> Result<u64, ReconstructionError> {
    total.checked_add(next).ok_or(ReconstructionError(
        "reconstruction omission count overflow",
    ))
}
