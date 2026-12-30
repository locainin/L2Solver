use super::evidence::{FlowContribution, FlowEvidence, add_flow_evidence, initial_store_case};
use crate::{
    investigation::{BuildInput, BuildResult, Record, build_selected_with_case},
    reconstruction::{Limits, Reconstructor},
    store::{
        FlowPageAnalysis, FlowPageCoverage, FlowPageError, Result, Source, Store, invalid, packets,
    },
};

impl Store {
    /// Visit bounded independent page Cases after one flow's retained prefix
    ///
    /// Pages preserve original packet numbers and use the canonical selected-record
    /// investigation path. Each source frame is integrity checked once as it enters a page.
    /// Page boundaries remain explicit; protocol state is never joined between Cases.
    ///
    /// # Errors
    /// Rejects an invalid prefix, a record that cannot fit any page, changed source bytes,
    /// analysis failures, visitor failures, and counter overflow
    pub fn visit_flow_pages_after_prefix(
        &self,
        flow: i64,
        retained_prefix_records: u64,
        limits: Limits,
        mut visitor: impl FnMut(FlowPageAnalysis) -> Result<()>,
    ) -> Result<FlowPageCoverage> {
        self.visit_flow_pages_after_prefix_with_replay(
            flow,
            retained_prefix_records,
            limits,
            |_, _, _, _| Ok(None::<(_, ())>),
            |page, _| visitor(page),
        )
    }

    /// Consult a sealed page before running the selected-record investigation
    ///
    /// The callback receives the one-based page number, first and last packet
    /// and exact selected count. It may supply a verified result and visitor state
    ///
    /// # Errors
    /// Rejects changed input, invalid page boundaries, analysis or visitor failures
    pub fn visit_flow_pages_after_prefix_with_replay<T>(
        &self,
        flow: i64,
        retained_prefix_records: u64,
        limits: Limits,
        replay: impl FnMut(u64, u32, u32, u64) -> Result<Option<(BuildResult, T)>>,
        visitor: impl FnMut(FlowPageAnalysis, Option<T>) -> Result<()>,
    ) -> Result<FlowPageCoverage> {
        Reconstructor::with_limits(limits)?;
        let (source, total_records, _) = self.flow_source(flow)?;
        if retained_prefix_records > total_records {
            return Err(invalid(
                "retained flow prefix exceeds the indexed flow record count",
            ));
        }
        let selected_records = total_records - retained_prefix_records;
        let coverage = FlowPageCoverage {
            selected_records,
            ..FlowPageCoverage::default()
        };
        if selected_records == 0 {
            return Ok(coverage);
        }
        let after_packet = flow_prefix_end(self, flow, retained_prefix_records)?;
        visit_flow_page_tail(
            self,
            FlowPageRequest {
                source: &source,
                flow,
                total_records,
                prefix_records: retained_prefix_records,
                selected_records,
                after_packet,
                limits,
            },
            replay,
            visitor,
        )
    }
}

#[derive(Clone, Copy)]
struct FlowPageRequest<'a> {
    source: &'a Source,
    flow: i64,
    total_records: u64,
    prefix_records: u64,
    selected_records: u64,
    after_packet: u32,
    limits: Limits,
}

fn visit_flow_page_tail<T>(
    store: &Store,
    request: FlowPageRequest<'_>,
    mut replay: impl FnMut(u64, u32, u32, u64) -> Result<Option<(BuildResult, T)>>,
    mut visitor: impl FnMut(FlowPageAnalysis, Option<T>) -> Result<()>,
) -> Result<FlowPageCoverage> {
    let mut coverage = FlowPageCoverage {
        selected_records: request.selected_records,
        ..FlowPageCoverage::default()
    };
    let mut after_packet = request.after_packet;
    let mut pending = None;
    let mut visited_records = 0_u64;
    let mut reader = packets::FrameReader::open(&store.sources.path(), &request.source.source_id)?;
    let mut contexts = packets::ContextCache::default();
    loop {
        let (page_packets, exhausted) = collect_flow_page_packets(
            &store.connection,
            request.flow,
            &mut after_packet,
            &mut pending,
            request.limits,
        )?;
        if page_packets.is_empty() {
            if exhausted {
                break;
            }
            return Err(FlowPageError::NoProgress.into());
        }

        let selected_records = u64::try_from(page_packets.len())?;
        visited_records = visited_records
            .checked_add(selected_records)
            .ok_or_else(|| invalid("flow page selected-record count overflowed"))?;
        let page_index = coverage
            .pages
            .checked_add(1)
            .ok_or_else(|| invalid("flow page count overflowed"))?;
        let (first_packet, last_packet) = flow_page_bounds(&page_packets)?;
        let hit = replay(page_index, first_packet, last_packet, selected_records)?;
        // Always check the retained source bytes, dropping each frame immediately
        // on a replay so no second native input buffer is built
        let records = read_flow_page_records(
            store,
            &mut reader,
            &mut contexts,
            request.flow,
            &request.source.source_id,
            page_packets,
            hit.is_none(),
        )?;
        let (result, state) = if let Some((result, state)) = hit {
            (result, Some(state))
        } else {
            let metadata = FlowPageMetadata {
                flow: request.flow,
                page_index,
                first_packet,
                last_packet,
                flow_selected_records: request.total_records,
                prefix_records_skipped: request.prefix_records,
                selected_records,
            };
            (build_flow_page(request, metadata, &records, store)?, None)
        };
        let page = FlowPageAnalysis {
            page_index,
            first_packet,
            last_packet,
            selected_records,
            retained_records: selected_records,
            omitted_records: 0,
            result,
        };
        coverage.pages = page_index;
        coverage.retained_records = coverage
            .retained_records
            .checked_add(page.retained_records)
            .ok_or_else(|| invalid("flow page retained-record count overflowed"))?;
        visitor(page, state)?;
        if exhausted {
            break;
        }
    }
    finish_flow_page_coverage(coverage, visited_records)
}

fn read_flow_page_records(
    store: &Store,
    reader: &mut packets::FrameReader,
    contexts: &mut packets::ContextCache,
    flow: i64,
    source_id: &str,
    rows: Vec<packets::FrameRow>,
    retain: bool,
) -> Result<Vec<Record>> {
    let mut records = Vec::new();
    if retain {
        records.try_reserve_exact(rows.len())?;
    }
    for row in rows {
        if row.packet.flow != Some(flow) || row.packet.source_id != source_id {
            return Err(invalid(
                "flow page record does not match its indexed source",
            ));
        }
        let frame = reader.read_frame(&store.connection, contexts, &row)?;
        if retain {
            records.push(Record {
                number: row.packet.number,
                frame,
            });
        }
    }
    Ok(records)
}

fn finish_flow_page_coverage(
    mut coverage: FlowPageCoverage,
    visited_records: u64,
) -> Result<FlowPageCoverage> {
    if visited_records != coverage.selected_records {
        return Err(invalid(
            "flow page count changed while indexed records were visited",
        ));
    }
    coverage.omitted_records = coverage
        .selected_records
        .checked_sub(coverage.retained_records)
        .ok_or_else(|| invalid("flow pages retained more records than selected"))?;
    if coverage.omitted_records != 0 {
        return Err(invalid("flow pages omitted an indexed flow record"));
    }
    Ok(coverage)
}

fn flow_prefix_end(store: &Store, flow: i64, prefix_records: u64) -> Result<u32> {
    if prefix_records == 0 {
        return Ok(0);
    }
    let offset = prefix_records - 1;
    Ok(store.connection.query_row(
        "SELECT number FROM packets WHERE flow=?1 ORDER BY number LIMIT 1 OFFSET ?2",
        rusqlite::params![flow, i64::try_from(offset)?],
        |row| row.get(0),
    )?)
}

fn collect_flow_page_packets(
    connection: &rusqlite::Connection,
    flow: i64,
    after_packet: &mut u32,
    pending: &mut Option<packets::FrameRow>,
    limits: Limits,
) -> Result<(Vec<packets::FrameRow>, bool)> {
    let mut page = Vec::new();
    let mut page_bytes = 0_usize;
    if let Some(row) = pending.take() {
        page_bytes = usize::try_from(row.packet.range.length)?;
        page.push(row);
    }

    let mut statement = connection.prepare_cached(&format!(
        "SELECT {} FROM packets p JOIN sources s ON s.id=p.source WHERE p.flow=?1 AND p.number>?2 ORDER BY p.number",
        packets::FRAME_ROW_COLUMNS
    ))?;
    let mut rows = statement.query(rusqlite::params![flow, *after_packet])?;
    let mut exhausted = true;
    while let Some(row) = rows.next()? {
        let frame_row = packets::frame_row(row)?;
        *after_packet = frame_row.packet.number;
        let frame_bytes = usize::try_from(frame_row.packet.range.length)?;
        if frame_bytes > limits.bytes {
            return Err(FlowPageError::RecordExceedsByteLimit {
                packet: frame_row.packet.number,
                frame_bytes: frame_row.packet.range.length,
                byte_limit: limits.bytes,
            }
            .into());
        }
        if !flow_page_fits(page.len(), page_bytes, frame_bytes, limits)? {
            if page.is_empty() {
                return Err(FlowPageError::NoProgress.into());
            }
            // The cursor passed this row, so pending supplies it once on the next page
            *pending = Some(frame_row);
            exhausted = false;
            break;
        }
        page_bytes = page_bytes
            .checked_add(frame_bytes)
            .ok_or_else(|| invalid("flow page byte count overflowed"))?;
        page.push(frame_row);
    }
    Ok((page, exhausted))
}

fn flow_page_fits(
    current_records: usize,
    current_bytes: usize,
    next_frame_bytes: usize,
    limits: Limits,
) -> Result<bool> {
    let next_records = current_records
        .checked_add(1)
        .ok_or_else(|| invalid("flow page record count overflowed"))?;
    let within_frames = u64::try_from(next_records)? <= limits.frames;
    let within_units = next_records <= limits.units;
    let within_bytes = current_bytes
        .checked_add(next_frame_bytes)
        .is_some_and(|bytes| bytes <= limits.bytes);
    Ok(within_frames && within_units && within_bytes)
}

fn build_flow_page(
    request: FlowPageRequest<'_>,
    metadata: FlowPageMetadata,
    records: &[Record],
    store: &Store,
) -> Result<BuildResult> {
    let source = request.source;
    let selected_records = metadata.selected_records;
    let input = BuildInput {
        label: &source.label,
        length: source.bytes,
        sha256_hex: source
            .source_id
            .strip_prefix("sha256:")
            .ok_or_else(|| invalid("invalid indexed source hash"))?,
        records,
        frames_seen: source.packets,
    };
    // Keep page and selection receipts before optional analysis can exhaust Case quotas
    let mut initial = initial_store_case(source, store)?;
    add_flow_page_evidence(&mut initial, source, metadata)?;
    let mut result =
        build_selected_with_case(input, selected_records, request.limits, initial.case)?;
    let retained_records = capture_summary_retained_records(&result)
        .ok_or_else(|| invalid("flow page is missing its retained record count"))?;
    if retained_records != selected_records {
        return Err(invalid(
            "bounded flow page did not retain every selected record",
        ));
    }
    result.case.add_limitation("This indexed flow page includes supported unfragmented transport envelopes and captured TCP prefixes; raw fragments remain in the source and may require separate reconstruction")?;
    result.case.mark_incomplete(
        "This bounded flow page is an independent selected-record analysis; TCP/session/application state was not joined across page boundaries, so objects split across pages remain unresolved",
    )?;
    result.complete = false;
    result.case.validate()?;
    Ok(result)
}

fn flow_page_bounds(records: &[packets::FrameRow]) -> Result<(u32, u32)> {
    let first = records
        .first()
        .map(|record| record.packet.number)
        .ok_or_else(|| invalid("cannot build an empty flow page"))?;
    let last = records
        .last()
        .map(|record| record.packet.number)
        .ok_or_else(|| invalid("cannot build an empty flow page"))?;
    Ok((first, last))
}

#[derive(Clone, Copy)]
struct FlowPageMetadata {
    flow: i64,
    page_index: u64,
    first_packet: u32,
    last_packet: u32,
    flow_selected_records: u64,
    prefix_records_skipped: u64,
    selected_records: u64,
}

fn add_flow_page_evidence(
    result: &mut BuildResult,
    source: &Source,
    metadata: FlowPageMetadata,
) -> Result<()> {
    let flows = [metadata.flow];
    let flow_counts = [FlowContribution {
        flow_id: metadata.flow,
        packet_records: metadata.selected_records,
    }];
    // Each page must retain every selected record or the analysis returns an error
    add_flow_evidence(
        result,
        &FlowEvidence {
            requested_flows: &flows,
            selected_flows: &flows,
            flow_counts: &flow_counts,
            source_id: &source.source_id,
            total: metadata.selected_records,
            retained: metadata.selected_records,
            omitted: 0,
            retention_limits: &[],
        },
    )?;
    result.case.add_node(
        "index_flow_page",
        None,
        Vec::new(),
        serde_json::json!({
            "flow_id": metadata.flow,
            "page_index": metadata.page_index,
            "first_packet": metadata.first_packet,
            "last_packet": metadata.last_packet,
            "flow_selected_records": metadata.flow_selected_records,
            "prefix_records_skipped": metadata.prefix_records_skipped,
            "selected_records": metadata.selected_records,
            "retained_records": metadata.selected_records,
            "omitted_records": 0,
        }),
    )?;
    Ok(())
}

pub(in crate::store) fn capture_summary_retained_records(result: &BuildResult) -> Option<u64> {
    result
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "capture_summary")
        .and_then(|node| node.details.get("retained_frames"))
        .and_then(serde_json::Value::as_u64)
}
