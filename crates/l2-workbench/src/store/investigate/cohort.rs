use super::evidence::{
    FlowContribution, FlowEvidence, add_flow_evidence, check_record_count, initial_store_case,
    omitted_records,
};
use crate::{
    investigation::{BuildInput, BuildResult, Record, build_selected_with_case},
    reconstruction::{Limits, RecordRetentionLimit},
    store::{Flow, Result, Source, Store, invalid, packets},
};
use std::collections::HashSet;

// Keep sorted index cohorts below the measured one-eighth crossover
const COHORT_INDEX_DENSITY_DIVISOR: u64 = 16;

struct SelectedFlowSource {
    flow_ids: Vec<i64>,
    counts: Vec<FlowContribution>,
    source: Source,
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

    pub(in crate::store) fn investigate_indexed_flows_with_packet_map(
        &self,
        flows: &[Flow],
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
                .is_some_and(|retained: &Source| retained.source_id != candidate.source_id)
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

    fn select_indexed_flows(&self, flows: &[Flow]) -> Result<SelectedFlowSource> {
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
        source: &Source,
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
        source: &Source,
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
