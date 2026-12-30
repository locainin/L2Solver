use super::support::{fail, require};
use l2_workbench::{
    measurement::LengthMeaning,
    protocol::{
        self, BoundaryCandidate, BoundaryExtractionReport, BoundaryStatus, ByteOrder,
        ByteRunSample, Direction, FrameBoundary, FramingKind, MessageContext, ProtocolLimits,
    },
};
use l2solver_fuzz::support::byte_at;

const MAX_CANDIDATES: usize = 8;
const MAX_FRAMES: usize = 8;

pub(super) fn exercise(input: &[u8]) {
    let framing = generated_framing(input);
    check_explicit_boundaries(input, &framing);
    let framings = [framing];

    let limits = protocol_limits(input.len(), 4);
    let run = ByteRunSample {
        sample: 1,
        context: None,
        bytes: input,
    };
    if let Ok(report) = protocol::extract_boundaries_with_limits(&run, &framings, limits) {
        let Ok(repeated) = protocol::extract_boundaries_with_limits(&run, &framings, limits) else {
            return;
        };
        require(report == repeated);
        check_boundary_candidates(&report, input);
        require(report.evaluated_candidates <= limits.max_candidates);
    }

    let run_width = input.len().div_ceil(4);
    let mut runs = Vec::new();
    for index in 0_usize..4 {
        let start = index.saturating_mul(run_width);
        let end = start.saturating_add(run_width).min(input.len());
        let bytes = input.get(start..end).unwrap_or_default();
        let session = if index < 2 { 1 } else { 2 };
        let direction = if index % 2 == 0 {
            Direction::FirstToSecond
        } else {
            Direction::SecondToFirst
        };
        let sample = match index {
            0 => 1,
            1 => 2,
            2 => 3,
            _ => 4,
        };
        runs.push(ByteRunSample {
            sample,
            context: Some(MessageContext {
                source: "fuzz-recovery-source".to_owned(),
                scope: "fuzz-recovery-scope".to_owned(),
                session,
                direction,
            }),
            bytes,
        });
    }

    let limits = protocol_limits(input.len(), runs.len());
    let Ok(first) = protocol::bootstrap_framing_with_execution_plan(&runs, limits) else {
        return;
    };
    let Ok(second) = protocol::bootstrap_framing_with_execution_plan(&runs, limits) else {
        return;
    };
    require(first == second);
    let report = &first.report;
    require(
        report
            .hypotheses
            .len()
            .saturating_add(report.omitted_hypothesis_details)
            == first.execution_plan.hypotheses.len(),
    );
    require(
        report
            .hypotheses
            .iter()
            .zip(&first.execution_plan.hypotheses)
            .all(|(retained, planned)| retained == planned),
    );
    check_bootstrap_report(report, runs.len());
    require_session_split_for_samples(&runs, &report.discovery_samples, &report.holdout_samples);
    for materialized in report.discovery.iter().chain(&report.holdout) {
        let Some(run) = runs
            .iter()
            .find(|run| run.sample == materialized.boundaries.sample)
        else {
            fail();
        };
        check_boundary_candidates(&materialized.boundaries, run.bytes);
    }
}

pub fn exercise_reconstructed_framing(
    reconstruction: &l2_workbench::reconstruction::ReconstructionReport,
) {
    let (run_count, total_bytes, maximum_run_bytes) = reconstruction_run_sizes(reconstruction);
    let limits = ProtocolLimits {
        max_samples: run_count.clamp(1, MAX_FRAMES),
        max_message_bytes: maximum_run_bytes.max(1),
        max_total_bytes: total_bytes.max(1),
        max_run_bytes: maximum_run_bytes.max(1),
        max_prefix_offset: 7,
        max_candidates: MAX_CANDIDATES,
        max_retained_frames: MAX_FRAMES,
        max_report_bytes: 4_096,
    };
    let Ok(report) = protocol::discover_reconstructed_framing_with_limits(
        "fuzz-recovery-source",
        reconstruction,
        limits,
    ) else {
        return;
    };
    let Ok(repeated) = protocol::discover_reconstructed_framing_with_limits(
        "fuzz-recovery-source",
        reconstruction,
        limits,
    ) else {
        return;
    };
    require(report.bootstrap == repeated.bootstrap);
    require(report.input_omissions == repeated.input_omissions);
    require(report.runs.len() == repeated.runs.len());
    for (first, second) in report.runs.iter().zip(&repeated.runs) {
        require(first.sample == second.sample);
        require(first.stream_index == second.stream_index);
        require(first.stream_offset == second.stream_offset);
        require(first.bytes == second.bytes);
        require(first.origins == second.origins);
    }

    let Some(bootstrap) = report.bootstrap.as_ref() else {
        require(report.runs.is_empty());
        return;
    };
    check_bootstrap_report(bootstrap, limits.max_samples);
    require_session_split(&report.runs, &report.streams, bootstrap);

    for run in &report.runs {
        let Some(stream) = report.streams.get(run.stream_index) else {
            fail();
        };
        require(stream.session_first_packet > 0);
        require(stream.context.session == u64::from(stream.session_first_packet));
        if let Some(materialized) = report.framing_for_run(run.sample) {
            check_boundary_candidates(&materialized.boundaries, run.bytes);
            for candidate in &materialized.boundaries.candidates {
                check_reconstructed_candidate(run, candidate);
            }
        }
    }
    require(report.input_omissions.omitted_runs <= run_count);
    require(
        report
            .runs
            .len()
            .saturating_add(report.input_omissions.omitted_runs)
            <= run_count,
    );
    if !report.reconstruction.complete || report.input_omissions.omitted_runs > 0 {
        require(report.is_partial());
    }
}

fn check_bootstrap_report(
    report: &l2_workbench::protocol::FramingBootstrapReport,
    maximum_runs: usize,
) {
    let runs = report.discovery.len().saturating_add(report.holdout.len());
    require(runs <= maximum_runs);
    let omitted_candidates = report
        .discovery
        .iter()
        .filter_map(|run| run.candidate_generation_omissions)
        .fold(0_usize, usize::saturating_add);
    require(report.omitted_candidates == omitted_candidates);
    let detail_runs = report.discovery.iter().chain(&report.holdout);
    let omitted_candidate_details = detail_runs
        .clone()
        .map(|run| run.boundaries.omitted_candidate_details)
        .fold(0_usize, usize::saturating_add);
    let omitted_alias_candidates = report
        .discovery
        .iter()
        .chain(&report.holdout)
        .map(|run| run.boundaries.omitted_alias_candidates)
        .fold(0_usize, usize::saturating_add);
    require(report.omitted_candidate_details == omitted_candidate_details);
    require(report.omitted_alias_candidates == omitted_alias_candidates);
    require(report.search_exhaustive_within_plan == (report.omitted_candidates == 0));
    require(
        report.report_details_complete
            == (report.omitted_hypothesis_details == 0
                && report.omitted_candidate_details == 0
                && report.omitted_alias_candidates == 0
                && report
                    .discovery
                    .iter()
                    .chain(&report.holdout)
                    .all(|run| run.boundaries.report_details_complete)),
    );
}

fn generated_framing(input: &[u8]) -> FramingKind {
    match byte_at(input, 0) % 3 {
        0 => FramingKind::Delimiter {
            byte: byte_at(input, 1),
        },
        1 => FramingKind::FixedSize {
            bytes: usize::from(byte_at(input, 1) % 16).saturating_add(1),
        },
        _ => {
            let width = match byte_at(input, 2) % 4 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => 8,
            };
            FramingKind::LengthPrefix {
                offset: usize::from(byte_at(input, 1) % 8),
                width,
                byte_order: if byte_at(input, 3) & 1 == 0 {
                    ByteOrder::BigEndian
                } else {
                    ByteOrder::LittleEndian
                },
                meaning: if byte_at(input, 4) & 1 == 0 {
                    LengthMeaning::WholeMessage
                } else {
                    LengthMeaning::BytesAfterField
                },
            }
        }
    }
}

fn check_explicit_boundaries(input: &[u8], framing: &FramingKind) {
    let mut cursor = 0;
    for boundary in protocol::frame_boundaries(input, framing) {
        let range = match boundary {
            FrameBoundary::Frame(range) | FrameBoundary::Tail { range, .. } => range,
        };
        require(range.start == cursor);
        require(range.start <= range.end);
        require(range.end <= input.len());
        cursor = range.end;
    }
    require(cursor == input.len());
}

fn check_boundary_candidates(report: &BoundaryExtractionReport, bytes: &[u8]) {
    require(report.candidates.len() <= report.evaluated_candidates);
    require(
        report
            .candidates
            .len()
            .checked_add(report.omitted_candidate_details)
            == Some(report.evaluated_candidates),
    );
    require(report.search_exhaustive_within_plan == (report.omitted_candidates == 0));
    require(
        report.report_details_complete
            == (report.omitted_candidate_details == 0
                && report.omitted_alias_candidates == 0
                && report
                    .candidates
                    .iter()
                    .all(|candidate| candidate.omitted_frames == 0)),
    );
    for candidate in &report.candidates {
        check_one_boundary_candidate(candidate, bytes);
    }
}

fn check_one_boundary_candidate(candidate: &BoundaryCandidate, bytes: &[u8]) {
    // Replay the full rule independently of the bounded explicit preview
    let retained = candidate
        .frame_count
        .checked_sub(candidate.omitted_frames)
        .unwrap_or_else(|| fail());
    require(candidate.frames.len() <= retained);
    let mut count = 0;
    let mut cursor = 0;
    let mut compact = Vec::new();
    let mut fixed = 0;
    let mut tail = None;
    let mut status = BoundaryStatus::Complete;
    for boundary in protocol::frame_boundaries(bytes, &candidate.kind) {
        let range = match boundary {
            FrameBoundary::Frame(range) => {
                if let Some(explicit) = candidate.frames.get(count) {
                    require(*explicit == range);
                } else if count < retained {
                    if matches!(candidate.kind, FramingKind::FixedSize { .. }) {
                        fixed += 1;
                    } else {
                        append_length(&mut compact, range.end - range.start);
                    }
                }
                count += 1;
                range
            }
            FrameBoundary::Tail {
                range,
                status: reason,
            } => {
                tail = Some(range);
                status = reason;
                range
            }
        };
        require(range.start == cursor && range.start < range.end && range.end <= bytes.len());
        cursor = range.end;
    }
    require(cursor == bytes.len() && count == candidate.frame_count);
    require(candidate.additional_fixed_frames == (fixed > 0).then_some(fixed));
    require(candidate.additional_lengths_uleb128_hex == l2_core::hex::encode_hex(&compact));
    require(candidate.trailing == tail && candidate.status == status);
    require(candidate.issue_offset == tail.map(|range| range.start));
}

fn append_length(output: &mut Vec<u8>, mut n: usize) {
    // The final byte has no continuation bit, even at an exact power of 128
    while n >= 128 {
        output.push(u8::try_from(n % 128).unwrap() | 0x80);
        n /= 128;
    }
    output.push(u8::try_from(n).unwrap());
}

fn require_session_split_for_samples(
    runs: &[ByteRunSample<'_>],
    discovery_samples: &[u64],
    holdout_samples: &[u64],
) {
    let mut seen = std::collections::HashSet::new();
    for sample in discovery_samples.iter().chain(holdout_samples) {
        require(seen.insert(*sample));
        require(runs.iter().any(|run| run.sample == *sample));
    }
    require(seen.len() == runs.len());
    for discovery in discovery_samples {
        let Some(discovery_session) = runs
            .iter()
            .find(|run| run.sample == *discovery)
            .and_then(|run| run.context.as_ref())
            .map(|context| context.session)
        else {
            fail();
        };
        for holdout in holdout_samples {
            let Some(holdout_session) = runs
                .iter()
                .find(|run| run.sample == *holdout)
                .and_then(|run| run.context.as_ref())
                .map(|context| context.session)
            else {
                fail();
            };
            require(discovery_session != holdout_session);
        }
    }
}

fn require_session_split(
    runs: &[l2_workbench::protocol::ReconstructedFramingRun<'_>],
    streams: &[l2_workbench::protocol::ReconstructedFramingStream<'_>],
    bootstrap: &l2_workbench::protocol::FramingBootstrapReport,
) {
    let mut seen = std::collections::HashSet::new();
    for sample in bootstrap
        .discovery_samples
        .iter()
        .chain(&bootstrap.holdout_samples)
    {
        require(seen.insert(*sample));
        require(runs.iter().any(|run| run.sample == *sample));
    }
    require(seen.len() == runs.len());
    for discovery in &bootstrap.discovery_samples {
        let Some(discovery_session) = reconstructed_session(runs, streams, *discovery) else {
            fail();
        };
        for holdout in &bootstrap.holdout_samples {
            let Some(holdout_session) = reconstructed_session(runs, streams, *holdout) else {
                fail();
            };
            require(discovery_session != holdout_session);
        }
    }
}

fn reconstructed_session(
    runs: &[l2_workbench::protocol::ReconstructedFramingRun<'_>],
    streams: &[l2_workbench::protocol::ReconstructedFramingStream<'_>],
    sample: u64,
) -> Option<u64> {
    let run = runs.iter().find(|run| run.sample == sample)?;
    streams
        .get(run.stream_index)
        .map(|stream| stream.context.session)
}

fn check_reconstructed_candidate(
    run: &l2_workbench::protocol::ReconstructedFramingRun<'_>,
    candidate: &BoundaryCandidate,
) {
    // Compact and omitted preview ranges must also map back to captured bytes
    for boundary in protocol::frame_boundaries(run.bytes, &candidate.kind) {
        let range = match boundary {
            FrameBoundary::Frame(range) | FrameBoundary::Tail { range, .. } => range,
        };
        let Ok(mapping) = run.map_range(range) else {
            fail();
        };
        require(mapping.run_range == range);
        let expected_start = run.stream_offset.checked_add(range.start);
        let expected_end = run.stream_offset.checked_add(range.end);
        require(Some(mapping.stream_range.start) == expected_start);
        require(Some(mapping.stream_range.end) == expected_end);
        for origin in &mapping.origins {
            require(origin.offset >= mapping.stream_range.start);
            let Some(origin_end) = origin.offset.checked_add(origin.length) else {
                fail();
            };
            require(origin_end <= mapping.stream_range.end);
        }
        let mut covered_to = mapping.stream_range.start;
        for origin in &mapping.origins {
            require(origin.offset <= covered_to);
            let Some(origin_end) = origin.offset.checked_add(origin.length) else {
                fail();
            };
            covered_to = covered_to.max(origin_end);
            if covered_to >= mapping.stream_range.end {
                break;
            }
        }
        require(covered_to >= mapping.stream_range.end);
    }
}

fn reconstruction_run_sizes(
    reconstruction: &l2_workbench::reconstruction::ReconstructionReport,
) -> (usize, usize, usize) {
    let mut run_count = 0_usize;
    let mut total_bytes = 0_usize;
    let mut maximum_run_bytes = 0_usize;
    for session in &reconstruction.sessions {
        for stream in &session.directions {
            for run in stream.runs() {
                run_count = run_count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(run.bytes.len());
                maximum_run_bytes = maximum_run_bytes.max(run.bytes.len());
            }
        }
    }
    (run_count, total_bytes, maximum_run_bytes)
}

fn protocol_limits(input_length: usize, sample_count: usize) -> ProtocolLimits {
    let input_limit = input_length.max(1);
    ProtocolLimits {
        max_samples: sample_count.clamp(1, MAX_FRAMES),
        max_message_bytes: input_limit,
        max_total_bytes: input_limit,
        max_run_bytes: input_limit,
        max_prefix_offset: 7,
        max_candidates: MAX_CANDIDATES,
        max_retained_frames: MAX_FRAMES,
        max_report_bytes: 4_096,
    }
}
