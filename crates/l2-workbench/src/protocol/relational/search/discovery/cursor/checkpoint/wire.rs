use super::super::super::super::super::model::{RelationalFalsification, RelationalSessionCheck};
use super::super::{
    CandidateId, LocatorCandidate, LocatorPairSchedule, PairPosition, Position, RankedPairEntry,
    RelationalCursorError, RelationalFit, RelationalFitStatus, RelationalSessionId,
    RelationalTransformCandidate, RelationalTransformRule, RelationalTransformStatus,
    RetainedCandidate, SearchState, output_codec::CandidateOutputsRef,
};
use crate::job::{
    Job, JobError, JsonMemoryError, MemoryBudget, MemoryClass, MemoryError, MemoryLease,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeStruct};
use serde_json::{Value, value::RawValue};
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::BTreeSet,
    io::{self, Write},
};

#[derive(Serialize, Deserialize)]
#[serde(remote = "RelationalTransformCandidate", deny_unknown_fields)]
struct CandidateSerde {
    rule: RelationalTransformRule,
    #[serde(with = "FitSerde")]
    discovery: RelationalFit,
    #[serde(with = "FitSerde")]
    heldout: RelationalFit,
    status: RelationalTransformStatus,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "RelationalFit", deny_unknown_fields)]
struct FitSerde {
    status: RelationalFitStatus,
    supported_sessions: Vec<RelationalSessionId>,
    contradicted_sessions: Vec<RelationalSessionId>,
    unresolved_sessions: Vec<RelationalSessionId>,
    #[serde(with = "checks_serde")]
    checks: Vec<RelationalSessionCheck>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "RelationalSessionCheck", deny_unknown_fields)]
struct CheckSerde {
    session: RelationalSessionId,
    seed_sample: Option<u64>,
    payload_samples: Vec<u64>,
    status: RelationalFitStatus,
    output_length: Option<usize>,
    output_sha256: Option<String>,
    #[serde(with = "opt_falsification")]
    falsification: Option<RelationalFalsification>,
}

mod checks_serde {
    use super::{CheckSerde, RelationalSessionCheck};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Item(#[serde(with = "CheckSerde")] RelationalSessionCheck);

    #[derive(Serialize)]
    #[serde(transparent)]
    struct ItemRef<'a>(
        #[serde(serialize_with = "CheckSerde::serialize")] &'a RelationalSessionCheck,
    );

    pub(super) fn serialize<S: Serializer>(
        checks: &[RelationalSessionCheck],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(checks.iter().map(ItemRef))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<RelationalSessionCheck>, D::Error> {
        Vec::<Item>::deserialize(deserializer)
            .map(|items| items.into_iter().map(|item| item.0).collect())
    }
}

#[derive(Serialize, Deserialize)]
enum FalsificationWire<'a> {
    SeedMessageCount {
        observed: usize,
    },
    NoPayloadMessages,
    SeedRangeUnavailable,
    SeedLengthMismatch {
        expected: usize,
        observed: Option<u64>,
    },
    PayloadLengthMismatch {
        expected: usize,
        observed: Option<u64>,
    },
    EmptyPayloadRange,
    TransformFailed {
        reason: Cow<'a, str>,
    },
}

mod opt_falsification {
    use super::{FalsificationWire as W, RelationalFalsification as F};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::borrow::Cow;

    #[expect(
        clippy::ref_option,
        reason = "serde(with) supplies the field as &Option<T>"
    )]
    pub(super) fn serialize<S: Serializer>(
        value: &Option<F>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let wire = value
            .as_ref()
            .map(|item| match item {
                F::SeedMessageCount { observed } => Ok(W::SeedMessageCount {
                    observed: *observed,
                }),
                F::NoPayloadMessages => Ok(W::NoPayloadMessages),
                F::SeedRangeUnavailable => Ok(W::SeedRangeUnavailable),
                F::SeedLengthMismatch { expected, observed } => Ok(W::SeedLengthMismatch {
                    expected: *expected,
                    observed: *observed,
                }),
                F::PayloadLengthMismatch { expected, observed } => Ok(W::PayloadLengthMismatch {
                    expected: *expected,
                    observed: *observed,
                }),
                F::EmptyPayloadRange => Ok(W::EmptyPayloadRange),
                F::TransformFailed { reason } => Ok(W::TransformFailed {
                    reason: Cow::Borrowed(reason),
                }),
                _ => Err(serde::ser::Error::custom(
                    "unsupported parser failure in across-session cursor",
                )),
            })
            .transpose()?;
        wire.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<F>, D::Error> {
        Option::<W<'static>>::deserialize(deserializer).map(|wire| {
            wire.map(|item| match item {
                W::SeedMessageCount { observed } => F::SeedMessageCount { observed },
                W::NoPayloadMessages => F::NoPayloadMessages,
                W::SeedRangeUnavailable => F::SeedRangeUnavailable,
                W::SeedLengthMismatch { expected, observed } => {
                    F::SeedLengthMismatch { expected, observed }
                }
                W::PayloadLengthMismatch { expected, observed } => {
                    F::PayloadLengthMismatch { expected, observed }
                }
                W::EmptyPayloadRange => F::EmptyPayloadRange,
                W::TransformFailed { reason } => F::TransformFailed {
                    reason: reason.into_owned(),
                },
            })
        })
    }
}

pub(in crate::protocol::relational::search::discovery) fn deserialize_candidate<
    'de,
    D: Deserializer<'de>,
>(
    deserializer: D,
) -> Result<RelationalTransformCandidate, D::Error> {
    CandidateSerde::deserialize(deserializer)
}

pub(super) struct EncodedAssessment {
    pub(super) bytes: Vec<u8>,
    pub(super) _memory: MemoryLease,
}

impl Serialize for EncodedAssessment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value: &RawValue =
            serde_json::from_slice(&self.bytes).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

struct RetainedSeq<'a, T> {
    candidates: &'a [RetainedCandidate<T>],
    assessments: &'a [EncodedAssessment],
}
impl<T> Serialize for RetainedSeq<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.candidates.iter().zip(self.assessments).map(
            |(candidate, assessment)| RetainedRef {
                candidate: &candidate.candidate,
                priority: candidate.priority,
                assessment,
                outputs: candidate.outputs.as_ref().map(CandidateOutputsRef::from),
                captured_output_bytes: candidate.captured_output_bytes,
                output_capture_omitted: candidate.output_capture_omitted,
                search_order: candidate.search_order,
            },
        ))
    }
}

#[derive(Serialize)]
struct RetainedRef<'a> {
    #[serde(serialize_with = "CandidateSerde::serialize")]
    candidate: &'a RelationalTransformCandidate,
    priority: u8,
    assessment: &'a EncodedAssessment,
    outputs: Option<CandidateOutputsRef<'a>>,
    captured_output_bytes: usize,
    output_capture_omitted: bool,
    search_order: usize,
}

pub(super) struct SearchRef<'a, T> {
    pub(super) search: &'a SearchState<T>,
    pub(super) assessments: &'a [EncodedAssessment],
}
impl<T> Serialize for SearchRef<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let search = self.search;
        let mut state = serializer.serialize_struct("SearchState", 21)?;
        state.serialize_field(
            "candidates",
            &RetainedSeq {
                candidates: &search.candidates,
                assessments: self.assessments,
            },
        )?;
        state.serialize_field("candidates_examined", &search.candidates_examined)?;
        state.serialize_field(
            "history_reused_rejections",
            &search.history_reused_rejections,
        )?;
        state.serialize_field("history_reused_published", &search.history_reused_published)?;
        state.serialize_field(
            "history_recording_omissions",
            &search.history_recording_omissions,
        )?;
        state.serialize_field(
            "equivalent_candidate_aliases",
            &search.equivalent_candidate_aliases,
        )?;
        state.serialize_field("omitted_candidates", &search.omitted_candidates)?;
        state.serialize_field("omitted_candidates_exact", &search.omitted_candidates_exact)?;
        state.serialize_field("work_bytes", &search.work_bytes)?;
        state.serialize_field("search_exhaustive", &search.search_exhaustive)?;
        state.serialize_field("search_limit", &search.search_limit)?;
        state.serialize_field("search_limits", &search.search_limits)?;
        state.serialize_field(
            "locator_candidates_examined",
            &search.locator_candidates_examined,
        )?;
        state.serialize_field(
            "prefix_probe_hypotheses_examined",
            &search.prefix_probe_hypotheses_examined,
        )?;
        state.serialize_field("prefix_probes_examined", &search.prefix_probes_examined)?;
        state.serialize_field(
            "prefix_probe_cache_reuses",
            &search.prefix_probe_cache_reuses,
        )?;
        state.serialize_field(
            "prefix_probe_candidates_with_novelty",
            &search.prefix_probe_candidates_with_novelty,
        )?;
        state.serialize_field("prefix_probe_work_bytes", &search.prefix_probe_work_bytes)?;
        state.serialize_field("prefix_probe_complete", &search.prefix_probe_complete)?;
        state.serialize_field("output_bytes_retained", &search.output_bytes_retained)?;
        state.serialize_field("output_capture_omissions", &search.output_capture_omissions)?;
        state.end()
    }
}

#[derive(Serialize)]
#[serde(bound(serialize = ""))]
pub(super) struct CursorRef<'a, T> {
    pub(super) identity: [u8; 32],
    pub(super) history_identity: Option<[u8; 32]>,
    pub(super) search: SearchRef<'a, T>,
    pub(super) payload_locators: &'a [LocatorCandidate],
    pub(super) absolute_locators_complete: bool,
    pub(super) initial_pairs: &'a [(usize, usize)],
    pub(super) pre_evaluated: &'a BTreeSet<CandidateId>,
    pub(super) position: PositionRef<'a>,
}

#[derive(Serialize)]
pub(super) struct PositionRef<'a> {
    pub(super) stage: PairStageRef<'a>,
    pub(super) current: &'a Option<PairPosition>,
}

#[derive(Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub(super) enum PairStageRef<'a> {
    Initial { next: usize },
    Absolute { schedule: SavedScheduleRef<'a> },
    Anchored { next: usize },
}

#[derive(Serialize)]
pub(super) struct SavedScheduleRef<'a> {
    initial_pair_cursor: usize,
    stream_cursor: usize,
    pairs_returned: usize,
    header: &'a [Reverse<RankedPairEntry>],
    aligned: &'a [Reverse<RankedPairEntry>],
    fallback: &'a [Reverse<RankedPairEntry>],
}

impl<'a> From<&'a LocatorPairSchedule> for SavedScheduleRef<'a> {
    fn from(schedule: &'a LocatorPairSchedule) -> Self {
        Self {
            initial_pair_cursor: schedule.initial_pair_cursor,
            stream_cursor: schedule.stream_cursor,
            pairs_returned: schedule.pairs_returned,
            header: schedule.header_aligned.pending.as_slice(),
            aligned: schedule.aligned.pending.as_slice(),
            fallback: schedule.fallback.pending.as_slice(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CursorOwned {
    pub(super) identity: [u8; 32],
    pub(super) history_identity: Option<[u8; 32]>,
    pub(super) search: SearchState<Value>,
    pub(super) payload_locators: Vec<LocatorCandidate>,
    pub(super) absolute_locators_complete: bool,
    pub(super) initial_pairs: Vec<(usize, usize)>,
    pub(super) pre_evaluated: Vec<CandidateId>,
    pub(super) position: Position,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope<'a> {
    pub(super) version: u32,
    pub(super) digest: [u8; 32],
    #[serde(borrow)]
    pub(super) payload: &'a RawValue,
}

pub(super) struct LimitedWriter<'a> {
    pub(super) bytes: Vec<u8>,
    limit: usize,
    pub(super) memory: MemoryLease,
    pub(super) failed_allocation: bool,
    pub(super) exceeded: bool,
    pub(super) memory_error: Option<MemoryError>,
    job: Option<&'a Job>,
    next_cancel_check: usize,
    pub(super) cancelled: bool,
}

impl<'a> LimitedWriter<'a> {
    pub(super) fn new(
        limit: usize,
        memory: &MemoryBudget,
        job: Option<&'a Job>,
    ) -> Result<Self, MemoryError> {
        Ok(Self {
            bytes: Vec::new(),
            limit,
            memory: memory.try_reserve(MemoryClass::Executor, 0)?,
            failed_allocation: false,
            exceeded: false,
            memory_error: None,
            job,
            next_cancel_check: 0,
            cancelled: false,
        })
    }

    pub(super) fn failure<E>(&self) -> RelationalCursorError<E> {
        if self.cancelled {
            RelationalCursorError::Search(JobError::Cancelled.into())
        } else if let Some(error) = self.memory_error {
            RelationalCursorError::Memory(JsonMemoryError::Memory(error))
        } else if self.failed_allocation {
            RelationalCursorError::AllocationFailed
        } else if self.exceeded {
            RelationalCursorError::CheckpointTooLarge
        } else {
            RelationalCursorError::InvalidCheckpoint
        }
    }
}

impl Write for LimitedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.bytes.len() >= self.next_cancel_check || bytes.len() >= 64 * 1024 {
            self.next_cancel_check = self.bytes.len().saturating_add(64 * 1024);
            if self.job.is_some_and(Job::is_cancelled) {
                self.cancelled = true;
                return Err(io::Error::other("checkpoint encoding cancelled"));
            }
        }
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(io::Error::other("checkpoint byte limit"));
        }
        let needed = self.bytes.len() + bytes.len();
        if needed > self.bytes.capacity() {
            let old_capacity = self.bytes.capacity();
            let target = old_capacity
                .checked_mul(2)
                .unwrap_or(self.limit)
                .max(needed)
                .min(self.limit);
            // Admit old and replacement buffers together while the allocator grows the Vec
            let peak = old_capacity
                .checked_add(target)
                .and_then(|size| u64::try_from(size).ok())
                .ok_or_else(|| io::Error::other("checkpoint capacity overflow"))?;
            if let Err(error) = self.memory.try_resize(peak) {
                self.memory_error = Some(error);
                return Err(io::Error::other("checkpoint memory admission"));
            }
            if self
                .bytes
                .try_reserve_exact(target.saturating_sub(self.bytes.len()))
                .is_err()
            {
                self.failed_allocation = true;
                return Err(io::Error::other("checkpoint allocation"));
            }
            let actual = u64::try_from(self.bytes.capacity())
                .map_err(|_| io::Error::other("checkpoint capacity overflow"))?;
            if let Err(error) = self.memory.try_resize(actual) {
                self.memory_error = Some(error);
                return Err(io::Error::other("checkpoint memory admission"));
            }
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) const fn memory_failure<E>(error: MemoryError) -> RelationalCursorError<E> {
    RelationalCursorError::Memory(JsonMemoryError::Memory(error))
}

pub(super) fn admit_parse_scratch<E>(
    memory: &mut MemoryLease,
    bytes: usize,
) -> Result<(), RelationalCursorError<E>> {
    let required = u64::try_from(bytes)
        .ok()
        .and_then(|bytes| bytes.checked_mul(3))
        .ok_or(RelationalCursorError::CheckpointTooLarge)?;
    memory
        .try_resize(memory.bytes().max(required))
        .map_err(memory_failure)
}
