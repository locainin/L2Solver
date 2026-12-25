use super::{Result, Store, invalid, packets};
use crate::{
    evidence::{FLOW_SELECTION_KIND, FLOW_SELECTION_PREDICATE},
    investigation::{BuildInput, BuildResult, Record, build_selected_with_case},
    reconstruction::{Limits, Reconstructor, RecordRetentionLimit, RecordRetentionStatus},
};
use serde::Serialize;
use std::collections::HashSet;

const FLOW_SELECTION_RECEIPT_SCHEMA_VERSION: u64 = 2;
// Keep sorted index cohorts below the measured one-eighth crossover
const COHORT_INDEX_DENSITY_DIVISOR: u64 = 16;

struct SelectedFlowSource {
    flow_ids: Vec<i64>,
    counts: Vec<FlowContribution>,
    source: super::Source,
}

struct FlowEvidence<'a> {
    requested_flows: &'a [i64],
    selected_flows: &'a [i64],
    flow_counts: &'a [FlowContribution],
    source_id: &'a str,
    total: u64,
    retained: u64,
    omitted: u64,
    retention_limits: &'a [RecordRetentionLimit],
}

#[derive(Serialize)]
struct FlowContribution {
    flow_id: i64,
    packet_records: u64,
}

#[derive(Serialize)]
struct FlowSelectionReceipt<'a> {
    requested_flow_ids: &'a [i64],
    flow_contributions: &'a [FlowContribution],
}

impl Store {
    /// Analyze a disk-indexed tuple through the canonical evidence and application engine
    ///
    /// All original records stay on disk when the bounded analysis retains only a prefix
    ///
    /// # Errors
    /// Rejects missing tuples, damaged source ranges, and invalid evidence metadata
    pub fn investigate_flow(&self, flow: i64) -> Result<BuildResult> {
        self.investigate_flows(&[flow], Limits::default())
    }

    /// Analyze the capture-order union of selected indexed flows from one retained source
    ///
    /// The supplied flow order is retained as selection evidence; repeated IDs select a flow once
    ///
    /// # Errors
    /// Rejects empty selections, missing flows, cross-source cohorts, damaged ranges, and invalid evidence
    pub fn investigate_flows(&self, flow_ids: &[i64], limits: Limits) -> Result<BuildResult> {
        self.read_snapshot(|store| {
            let selection = store.select_flow_sources(flow_ids)?;
            let selected_records = selection.counts.iter().try_fold(0_u64, |total, flow| {
                total
                    .checked_add(flow.packet_records)
                    .ok_or_else(|| invalid("selected flow record count overflow"))
            })?;
            store.investigate_selected_flows(flow_ids, &selection, selected_records, limits, None)
        })
    }

    pub(super) fn investigate_indexed_flows_with_packet_map(
        &self,
        flows: &[super::Flow],
        selected_records: u64,
        limits: Limits,
    ) -> Result<(BuildResult, Vec<(u32, i64)>)> {
        self.read_snapshot(|store| {
            let selection = store.select_indexed_flows(flows)?;
            let mut packet_flow_ids = Vec::new();
            packet_flow_ids
                .try_reserve_exact(usize::try_from(selected_records)?)
                .map_err(|_| invalid("cohort packet map allocation failed"))?;
            let result = store.investigate_selected_flows(
                &selection.flow_ids,
                &selection,
                selected_records,
                limits,
                Some(&mut packet_flow_ids),
            )?;
            Ok((result, packet_flow_ids))
        })
    }

    fn investigate_selected_flows(
        &self,
        requested_flow_ids: &[i64],
        selection: &SelectedFlowSource,
        selected_records: u64,
        limits: Limits,
        packet_flow_ids: Option<&mut Vec<(u32, i64)>>,
    ) -> Result<BuildResult> {
        let sparse_flow = self.sparse_single_flow(selection)?;
        let (records, total, retention_limits) = self.retain_flow_cohort(
            &selection.source,
            &selection.flow_ids,
            selected_records,
            sparse_flow,
            limits,
            packet_flow_ids,
        )?;
        let retained = u64::try_from(records.len())?;
        let omitted = omitted_records(total, retained)?;
        let input = BuildInput {
            label: &selection.source.label,
            length: selection.source.bytes,
            sha256_hex: selection
                .source
                .source_id
                .strip_prefix("sha256:")
                .ok_or_else(|| invalid("invalid indexed source hash"))?,
            records: &records,
            frames_seen: selection.source.packets,
        };
        // Preserve required scope and collection receipts before optional packet analysis
        let mut initial = initial_store_case(&selection.source, self.memory_budget())?;
        add_flow_evidence(
            &mut initial,
            &FlowEvidence {
                requested_flows: requested_flow_ids,
                selected_flows: &selection.flow_ids,
                flow_counts: &selection.counts,
                source_id: &selection.source.source_id,
                total,
                retained,
                omitted,
                retention_limits: &retention_limits,
            },
        )?;
        let mut result = build_selected_with_case(input, total, limits, initial.case)?;
        result.case.add_limitation("This indexed flow selection includes supported unfragmented transport envelopes and captured TCP prefixes; raw fragments remain in the source and may require separate reconstruction")?;
        Ok(result)
    }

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
        visitor: impl FnMut(super::FlowPageAnalysis) -> Result<()>,
    ) -> Result<super::FlowPageCoverage> {
        Reconstructor::with_limits(limits)?;
        let (source, total_records, _) = self.flow_source(flow)?;
        if retained_prefix_records > total_records {
            return Err(invalid(
                "retained flow prefix exceeds the indexed flow record count",
            ));
        }
        let selected_records = total_records - retained_prefix_records;
        let coverage = super::FlowPageCoverage {
            selected_records,
            ..super::FlowPageCoverage::default()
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
            visitor,
        )
    }

    fn select_flow_sources(&self, flow_ids: &[i64]) -> Result<SelectedFlowSource> {
        if flow_ids.is_empty() {
            return Err(invalid("at least one indexed flow must be selected"));
        }

        let mut selected_flows = Vec::new();
        let mut flow_counts = Vec::new();
        let mut seen_flows = HashSet::new();
        let mut source = None;
        for &flow in flow_ids {
            if flow <= 0 {
                return Err(invalid("indexed flow IDs must be positive"));
            }
            if !seen_flows.insert(flow) {
                continue;
            }
            let (candidate, packet_count, local_count) = self.flow_source(flow)?;
            check_record_count(local_count, packet_count)?;
            if source
                .as_ref()
                .is_some_and(|retained: &super::Source| retained.source_id != candidate.source_id)
            {
                return Err(invalid(
                    "selected indexed flows belong to different retained sources",
                ));
            }
            source.get_or_insert(candidate);
            selected_flows.push(flow);
            flow_counts.push(FlowContribution {
                flow_id: flow,
                packet_records: packet_count,
            });
        }
        let source = source.ok_or_else(|| invalid("at least one indexed flow must be selected"))?;
        Ok(SelectedFlowSource {
            flow_ids: selected_flows,
            counts: flow_counts,
            source,
        })
    }

    fn select_indexed_flows(&self, flows: &[super::Flow]) -> Result<SelectedFlowSource> {
        let first = flows
            .first()
            .ok_or_else(|| invalid("at least one indexed flow must be selected"))?;
        let mut flow_ids = Vec::with_capacity(flows.len());
        let mut counts = Vec::with_capacity(flows.len());
        for flow in flows {
            if flow.id <= 0 {
                return Err(invalid("indexed flow IDs must be positive"));
            }
            if flow.source_id != first.source_id {
                return Err(invalid(
                    "selected indexed flows belong to different retained sources",
                ));
            }
            flow_ids.push(flow.id);
            counts.push(FlowContribution {
                flow_id: flow.id,
                packet_records: flow.packets,
            });
        }
        Ok(SelectedFlowSource {
            flow_ids,
            counts,
            source: self.retained_source(&first.source_id)?,
        })
    }

    fn sparse_single_flow(&self, selection: &SelectedFlowSource) -> Result<Option<i64>> {
        let [flow] = selection.counts.as_slice() else {
            return Ok(None);
        };
        // Dense selections keep the source-order plan, which already scans their natural prefix
        if flow.packet_records > selection.source.packets / 2 || !self.has_packet_flow_index()? {
            return Ok(None);
        }
        Ok(Some(flow.flow_id))
    }

    fn has_packet_flow_index(&self) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='index' AND name='packets_flow' AND tbl_name='packets')",
            [],
            |row| row.get(0),
        )?)
    }

    fn retain_flow_cohort(
        &self,
        source: &super::Source,
        flow_ids: &[i64],
        selected_records: u64,
        sparse_flow: Option<i64>,
        limits: Limits,
        mut packet_flow_ids: Option<&mut Vec<(u32, i64)>>,
    ) -> Result<(Vec<Record>, u64, Vec<RecordRetentionLimit>)> {
        let mut reader = packets::FrameReader::open(&self.sources.path(), &source.source_id)?;
        let mut contexts = packets::ContextCache::default();
        let byte_limit = u64::try_from(limits.bytes)?;
        let mut retained_bytes = 0_u64;
        let mut records = Vec::new();
        let mut retention_limits = Vec::new();
        let planning_limits = packet_flow_ids.is_none().then_some(limits);
        // The union query is capture ordered, so each budget keeps one source-order prefix
        let mut retain_packet = |row: packets::FrameRow| {
            let packet = &row.packet;
            if let Some(packet_flow_ids) = packet_flow_ids.as_deref_mut() {
                let flow = packet
                    .flow
                    .ok_or_else(|| invalid("selected cohort packet has no indexed flow"))?;
                packet_flow_ids.push((packet.number, flow));
            }
            let frame_count = u64::try_from(records.len())?;
            let frame_limit_hit = frame_count == limits.frames;
            let byte_limit_hit = packet.range.length > byte_limit - retained_bytes;
            let unit_limit_hit = records.len() == limits.units;
            if frame_limit_hit || byte_limit_hit || unit_limit_hit {
                if frame_limit_hit {
                    retention_limits.push(RecordRetentionLimit::Frames);
                }
                if byte_limit_hit {
                    retention_limits.push(RecordRetentionLimit::Bytes);
                }
                if unit_limit_hit {
                    retention_limits.push(RecordRetentionLimit::Units);
                }
                return Ok(false);
            }
            let frame = reader.read_frame(&self.connection, &mut contexts, &row)?;
            retained_bytes += packet.range.length;
            records.push(Record {
                number: packet.number,
                frame,
            });
            Ok(true)
        };
        let total = if let Some(flow) = sparse_flow {
            self.visit_sparse_flow_packets(
                &source.source_id,
                flow,
                selected_records,
                &mut retain_packet,
            )?
        } else {
            self.visit_flow_cohort_packets(
                source,
                flow_ids,
                selected_records,
                planning_limits,
                &mut retain_packet,
            )?
        };
        Ok((records, total, retention_limits))
    }

    fn visit_sparse_flow_packets(
        &self,
        source_id: &str,
        flow: i64,
        selected_records: u64,
        mut visitor: impl FnMut(packets::FrameRow) -> Result<bool>,
    ) -> Result<u64> {
        let mut statement = self.connection.prepare_cached(&format!(
            "SELECT {} FROM sources s CROSS JOIN packets p INDEXED BY packets_flow ON p.source=s.id WHERE s.sha256=?2 AND p.flow=?1 ORDER BY p.number",
            packets::FRAME_ROW_COLUMNS
        ))?;
        let mut rows = statement.query(rusqlite::params![flow, source_id])?;
        let mut visited = 0_u64;
        let mut truncated = false;
        while let Some(row) = rows.next()? {
            visited = visited
                .checked_add(1)
                .ok_or_else(|| invalid("selected flow record count overflow"))?;
            if !visitor(packets::frame_row(row)?)? {
                truncated = true;
                break;
            }
        }
        // flow_source already counted this flow inside the same read snapshot
        if !truncated {
            check_record_count(visited, selected_records)?;
        }
        Ok(selected_records)
    }

    fn insert_cohort_flows(&self, flow_ids: &[i64]) -> Result<()> {
        self.connection
            .execute_batch("SAVEPOINT l2_workbench_cohort_insert")?;
        let inserted = (|| -> Result<()> {
            let mut statement = self
                .connection
                .prepare_cached("INSERT INTO temp.l2_workbench_cohort_flows(id) VALUES(?1)")?;
            for flow in flow_ids {
                statement.execute([flow])?;
            }
            Ok(())
        })();
        match inserted {
            Ok(()) => {
                self.connection
                    .execute_batch("RELEASE SAVEPOINT l2_workbench_cohort_insert")?;
                Ok(())
            }
            Err(error) => {
                let _ = self.connection.execute_batch(
                    "ROLLBACK TO SAVEPOINT l2_workbench_cohort_insert; RELEASE SAVEPOINT l2_workbench_cohort_insert",
                );
                Err(error)
            }
        }
    }

    fn visit_flow_cohort_packets(
        &self,
        source: &super::Source,
        flow_ids: &[i64],
        selected_records: u64,
        // None is reserved for visitors that consume every selected row
        limits: Option<Limits>,
        mut visitor: impl FnMut(packets::FrameRow) -> Result<bool>,
    ) -> Result<u64> {
        // A temporary table avoids a variable-count limit while keeping SQLite's sort file-backed
        self.connection.execute_batch(
            "DROP TABLE IF EXISTS temp.l2_workbench_cohort_flows; CREATE TEMP TABLE l2_workbench_cohort_flows (id INTEGER PRIMARY KEY)",
        )?;
        let selected = (|| {
            self.insert_cohort_flows(flow_ids)?;
            let indexed = self.has_packet_flow_index()?;
            // Many selected flows favor a source scan over individual index lookups
            let indexable = indexed
                && u64::try_from(flow_ids.len())? <= source.packets / COHORT_INDEX_DENSITY_DIVISOR;
            // A complete scan can validate the retained count without a duplicate SQL count
            let all_fit = match limits {
                None => true,
                Some(limits) => {
                    selected_records <= limits.frames
                        && selected_records <= u64::try_from(limits.units)?
                        && (source.bytes <= u64::try_from(limits.bytes)?
                            || selected_records
                                <= u64::try_from(limits.bytes / l2_capture::MAX_FRAME_LENGTH)?)
                }
            };
            if !all_fit {
                let count_query = if indexable {
                    "SELECT COUNT(*) FROM sources s CROSS JOIN temp.l2_workbench_cohort_flows f CROSS JOIN packets p INDEXED BY packets_flow ON p.source=s.id AND p.flow=f.id WHERE s.sha256=?1"
                } else {
                    "SELECT COUNT(*) FROM packets p JOIN sources s ON s.id=p.source JOIN temp.l2_workbench_cohort_flows f ON f.id=p.flow WHERE s.sha256=?1"
                };
                let count: u64 =
                    self.connection
                        .query_row(count_query, [&source.source_id], |row| row.get(0))?;
                check_record_count(count, selected_records)?;
            }
            // Sorting a prefix is wasted work, so use the index only when all records fit
            let sparse = indexable
                && selected_records <= source.packets / COHORT_INDEX_DENSITY_DIVISOR
                && all_fit;
            // Dense selections keep their natural source order without an extra sort
            let query = if sparse {
                format!(
                    "SELECT {} FROM sources s CROSS JOIN temp.l2_workbench_cohort_flows f CROSS JOIN packets p INDEXED BY packets_flow ON p.source=s.id AND p.flow=f.id WHERE s.sha256=?1 ORDER BY p.number",
                    packets::FRAME_ROW_COLUMNS
                )
            } else {
                format!(
                    "SELECT {} FROM packets p JOIN sources s ON s.id=p.source JOIN temp.l2_workbench_cohort_flows f ON f.id=p.flow WHERE s.sha256=?1 ORDER BY p.number",
                    packets::FRAME_ROW_COLUMNS
                )
            };
            let mut statement = self.connection.prepare_cached(&query)?;
            let mut rows = statement.query([&source.source_id])?;
            let mut visited = 0_u64;
            while let Some(row) = rows.next()? {
                visited = visited
                    .checked_add(1)
                    .ok_or_else(|| invalid("selected flow record count overflow"))?;
                if !visitor(packets::frame_row(row)?)? {
                    if all_fit {
                        return Err(invalid(
                            "selected cohort exceeded its validated packet limits",
                        ));
                    }
                    break;
                }
            }
            if all_fit {
                check_record_count(visited, selected_records)?;
            }
            Ok(selected_records)
        })();

        // Drop the temporary selection even when a database read or packet check fails
        let cleanup = self
            .connection
            .execute_batch("DROP TABLE temp.l2_workbench_cohort_flows");
        match (selected, cleanup) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error.into()),
            (Ok(total), Ok(())) => Ok(total),
        }
    }
}

#[derive(Clone, Copy)]
struct FlowPageRequest<'a> {
    source: &'a super::Source,
    flow: i64,
    total_records: u64,
    prefix_records: u64,
    selected_records: u64,
    after_packet: u32,
    limits: Limits,
}

fn visit_flow_page_tail(
    store: &Store,
    request: FlowPageRequest<'_>,
    mut visitor: impl FnMut(super::FlowPageAnalysis) -> Result<()>,
) -> Result<super::FlowPageCoverage> {
    let mut coverage = super::FlowPageCoverage {
        selected_records: request.selected_records,
        ..super::FlowPageCoverage::default()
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
            return Err(super::FlowPageError::NoProgress.into());
        }

        let records = read_flow_page_records(
            store,
            &mut reader,
            &mut contexts,
            request.flow,
            &request.source.source_id,
            page_packets,
        )?;
        visited_records = visited_records
            .checked_add(u64::try_from(records.len())?)
            .ok_or_else(|| invalid("flow page selected-record count overflowed"))?;
        let page_index = coverage
            .pages
            .checked_add(1)
            .ok_or_else(|| invalid("flow page count overflowed"))?;
        let page = build_flow_page(request, page_index, &records, store.memory_budget())?;
        coverage.pages = page_index;
        coverage.retained_records = coverage
            .retained_records
            .checked_add(page.retained_records)
            .ok_or_else(|| invalid("flow page retained-record count overflowed"))?;
        visitor(page)?;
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
) -> Result<Vec<Record>> {
    rows.into_iter()
        .map(|row| {
            if row.packet.flow != Some(flow) || row.packet.source_id != source_id {
                return Err(invalid(
                    "flow page record does not match its indexed source",
                ));
            }
            let frame = reader.read_frame(&store.connection, contexts, &row)?;
            Ok(Record {
                number: row.packet.number,
                frame,
            })
        })
        .collect()
}

fn finish_flow_page_coverage(
    mut coverage: super::FlowPageCoverage,
    visited_records: u64,
) -> Result<super::FlowPageCoverage> {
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
            return Err(super::FlowPageError::RecordExceedsByteLimit {
                packet: frame_row.packet.number,
                frame_bytes: frame_row.packet.range.length,
                byte_limit: limits.bytes,
            }
            .into());
        }
        if !flow_page_fits(page.len(), page_bytes, frame_bytes, limits)? {
            if page.is_empty() {
                return Err(super::FlowPageError::NoProgress.into());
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
    page_index: u64,
    records: &[Record],
    budget: Option<&crate::job::MemoryBudget>,
) -> Result<super::FlowPageAnalysis> {
    let source = request.source;
    let selected_records = u64::try_from(records.len())?;
    let (first_packet, last_packet) = flow_page_bounds(records)?;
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
    let metadata = FlowPageMetadata {
        flow: request.flow,
        page_index,
        first_packet,
        last_packet,
        flow_selected_records: request.total_records,
        prefix_records_skipped: request.prefix_records,
        selected_records,
    };
    // Keep page and selection receipts before optional analysis can exhaust Case quotas
    let mut initial = initial_store_case(source, budget)?;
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
    Ok(super::FlowPageAnalysis {
        page_index,
        first_packet,
        last_packet,
        selected_records,
        retained_records,
        omitted_records: 0,
        result,
    })
}

fn initial_store_case(
    source: &super::Source,
    budget: Option<&crate::job::MemoryBudget>,
) -> Result<BuildResult> {
    let case = if let Some(budget) = budget {
        crate::evidence::Case::with_memory_budget(budget)?
    } else {
        crate::evidence::Case::new()
    };
    let mut result = BuildResult {
        case,
        complete: true,
    };
    let hash = source
        .source_id
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("invalid indexed source hash"))?;
    let source_id = result
        .case
        .add_source(&source.label, "capture", source.bytes, hash, None)?;
    crate::capture_collection::apply_to_case(&mut result, &source_id, source.collection_summary)?;
    Ok(result)
}

fn flow_page_bounds(records: &[Record]) -> Result<(u32, u32)> {
    let first = records
        .first()
        .map(|record| record.number)
        .ok_or_else(|| invalid("cannot build an empty flow page"))?;
    let last = records
        .last()
        .map(|record| record.number)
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
    source: &super::Source,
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

pub(super) fn capture_summary_retained_records(result: &BuildResult) -> Option<u64> {
    result
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "capture_summary")
        .and_then(|node| node.details.get("retained_frames"))
        .and_then(serde_json::Value::as_u64)
}

fn omitted_records(total: u64, retained: u64) -> Result<u64> {
    total
        .checked_sub(retained)
        .ok_or_else(|| invalid("retained flow records exceeded selected record count"))
}

fn check_record_count(actual: u64, selected: u64) -> Result<()> {
    if actual != selected {
        return Err(invalid(
            "selected flow counts disagree with the source-local cohort packet count",
        ));
    }
    Ok(())
}

fn add_flow_evidence(result: &mut BuildResult, evidence: &FlowEvidence<'_>) -> Result<()> {
    let receipt = serde_json::to_vec(&FlowSelectionReceipt {
        requested_flow_ids: evidence.requested_flows,
        flow_contributions: evidence.flow_counts,
    })?;
    result.case.add_bytes_node(
        FLOW_SELECTION_KIND,
        &receipt,
        Vec::new(),
        serde_json::Value::Object(flow_selection_details(evidence)),
    )?;
    Ok(())
}

fn flow_selection_details(
    evidence: &FlowEvidence<'_>,
) -> serde_json::Map<String, serde_json::Value> {
    let retention_status = if evidence.omitted == 0 {
        RecordRetentionStatus::Complete
    } else {
        RecordRetentionStatus::ResourceTruncatedPrefix
    };
    let mut details: serde_json::Map<String, serde_json::Value> = [
        ("representation", serde_json::json!("json_blob")),
        (
            "receipt_schema_version",
            serde_json::json!(FLOW_SELECTION_RECEIPT_SCHEMA_VERSION),
        ),
        (
            "flow_count",
            serde_json::json!(evidence.selected_flows.len()),
        ),
        (
            "requested_flow_count",
            serde_json::json!(evidence.requested_flows.len()),
        ),
        (
            "duplicate_flow_selections_removed",
            serde_json::json!(evidence.requested_flows.len() - evidence.selected_flows.len()),
        ),
        ("selected_records", serde_json::json!(evidence.total)),
        (
            "retained_input_records",
            serde_json::json!(evidence.retained),
        ),
        ("omitted_records", serde_json::json!(evidence.omitted)),
        ("retention_status", serde_json::json!(retention_status)),
        (
            "retention_limits",
            serde_json::json!(evidence.retention_limits),
        ),
        ("source_id", serde_json::json!(evidence.source_id)),
        ("predicate", serde_json::json!(FLOW_SELECTION_PREDICATE)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    if let [flow_id] = evidence.requested_flows {
        details.insert("flow_id".to_owned(), serde_json::json!(flow_id));
    }
    details
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_records_rejects_underflow() -> Result<()> {
        assert_eq!(omitted_records(10, 4)?, 6);
        assert_eq!(omitted_records(10, 10)?, 0);
        assert!(omitted_records(3, 4).is_err());
        Ok(())
    }
}
