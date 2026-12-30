use super::{
    Flow, FlowCohortAnalysis, FlowCohortCoverage, Result, Store, invalid,
    investigate::capture_summary_retained_records,
};
use crate::{
    investigation::BuildResult,
    reconstruction::{Limits, Reconstructor},
};
use rusqlite::params;

const PAIR_SPOOL_SQL: &str = "DROP TABLE IF EXISTS temp.l2_workbench_ip_pair_groups;
    DROP TABLE IF EXISTS temp.l2_workbench_flow_stats;
    CREATE TEMP TABLE l2_workbench_ip_pair_groups(
        id INTEGER PRIMARY KEY,
        source INTEGER NOT NULL,
        scope INTEGER NOT NULL,
        address_a BLOB NOT NULL,
        address_b BLOB NOT NULL,
        flows INTEGER NOT NULL,
        records INTEGER NOT NULL DEFAULT 0,
        frame_bytes INTEGER NOT NULL DEFAULT 0,
        UNIQUE(source,scope,address_a,address_b)
    ) STRICT;
    INSERT INTO temp.l2_workbench_ip_pair_groups(
        id,source,scope,address_a,address_b,flows
    )
    SELECT
        ROW_NUMBER() OVER (ORDER BY source,scope,a,b),
        source,scope,a,b,COUNT(*)
    FROM flows
    GROUP BY source,scope,a,b
    HAVING COUNT(*)>1
    ORDER BY source,scope,a,b;
    CREATE TEMP TABLE l2_workbench_flow_stats(
        flow_id INTEGER PRIMARY KEY,
        source INTEGER NOT NULL,
        scope INTEGER NOT NULL,
        source_id TEXT NOT NULL,
        protocol INTEGER NOT NULL,
        a BLOB NOT NULL,
        ap INTEGER NOT NULL,
        b BLOB NOT NULL,
        bp INTEGER NOT NULL,
        first_packet INTEGER NOT NULL,
        last_packet INTEGER NOT NULL,
        packets INTEGER NOT NULL,
        frame_bytes INTEGER NOT NULL,
        payload_bytes INTEGER NOT NULL,
        scope_value BLOB NOT NULL
    ) STRICT;
    INSERT INTO temp.l2_workbench_flow_stats
    SELECT
        f.id,f.source,f.scope,s.sha256,f.protocol,f.a,f.ap,f.b,f.bp,
        MIN(p.number),MAX(p.number),COUNT(*),SUM(p.length),
        SUM(p.payload_length),c.value
    FROM temp.l2_workbench_ip_pair_groups groups
    JOIN flows f ON f.source=groups.source
        AND f.scope=groups.scope
        AND f.a=groups.address_a
        AND f.b=groups.address_b
    JOIN sources s ON s.id=f.source
    JOIN scopes c ON c.id=f.scope
    JOIN packets p ON p.flow=f.id
    GROUP BY f.id
    -- Omit a damaged flow so the pair count check catches it before chunk limits can hide it
    HAVING COUNT(*) FILTER (
        WHERE p.source!=f.source OR p.number NOT BETWEEN 1 AND s.packets
    )=0;
    CREATE INDEX temp.l2_workbench_flow_stats_ip_pair ON
        l2_workbench_flow_stats(source,scope,a,b,first_packet,flow_id);
    UPDATE temp.l2_workbench_ip_pair_groups AS groups
    SET (records,frame_bytes)=(
        SELECT SUM(flows.packets),SUM(flows.frame_bytes)
        FROM temp.l2_workbench_flow_stats flows
        WHERE flows.source=groups.source
            AND flows.scope=groups.scope
            AND flows.a=groups.address_a
            AND flows.b=groups.address_b
    );";

const INCOMPLETE_PAIR_SQL: &str = "SELECT EXISTS(
    SELECT 1
    FROM temp.l2_workbench_ip_pair_groups groups
    WHERE groups.flows != (
        SELECT COUNT(*)
        FROM temp.l2_workbench_flow_stats flows
        WHERE flows.source=groups.source
            AND flows.scope=groups.scope
            AND flows.a=groups.address_a
            AND flows.b=groups.address_b
    )
)";

struct PairKey {
    id: i64,
    flows: u64,
    records: u64,
    frame_bytes: u64,
}

#[derive(Clone, Copy)]
struct FlowCursor {
    first_packet: u32,
    flow_id: i64,
}

struct Chunk {
    flows: Vec<Flow>,
    records: u64,
    after: Option<FlowCursor>,
    oversized_flows: u64,
    exhausted: bool,
}

impl Store {
    /// Analyze bounded groups of flows sharing one source, scope, and unordered IP pair
    ///
    /// Ports and transport protocols do not split a pair group. Oversized groups are processed
    /// in source-order chunks, with the group marked split because cross-chunk relations are
    /// unresolved
    ///
    /// # Errors
    /// Returns invalid reconstruction limits, damaged indexes, analysis, or visitor failures
    pub fn visit_ip_pair_cohort_analyses(
        &self,
        limits: Limits,
        mut visitor: impl FnMut(FlowCohortAnalysis) -> Result<()>,
    ) -> Result<FlowCohortCoverage> {
        self.visit_ip_pair_cohort_analyses_with_replay(
            limits,
            |_, _, _| Ok(None::<(_, _, ())>),
            |analysis, _| visitor(analysis),
        )
    }

    /// Check an exact cohort selection before constructing its native Case
    ///
    /// The replay callback receives ordered members, split status and record count.
    /// It may supply a previously verified result, retained count and visitor state.
    /// The packet map is always derived from the current index
    ///
    /// # Errors
    /// Rejects invalid selections, inconsistent counts, source changes and visitor errors
    pub fn visit_ip_pair_cohort_analyses_with_replay<T>(
        &self,
        limits: Limits,
        mut replay: impl FnMut(&[Flow], bool, u64) -> Result<Option<(BuildResult, u64, T)>>,
        mut visitor: impl FnMut(FlowCohortAnalysis, Option<T>) -> Result<()>,
    ) -> Result<FlowCohortCoverage> {
        Reconstructor::with_limits(limits)?;
        // Temporary tables keep capture-wide grouping and member summaries off the heap
        self.prepare_pair_keys()?;
        let result = self.visit_prepared_pair_analyses(limits, &mut |chunk, split, coverage| {
            self.analyze_chunk(chunk, split, limits, coverage, &mut replay, &mut visitor)
        });
        let cleanup = self.connection.execute_batch(
            "DROP TABLE temp.l2_workbench_ip_pair_groups; DROP TABLE temp.l2_workbench_flow_stats;",
        );
        match (result, cleanup) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error.into()),
            (Ok(coverage), Ok(())) => Ok(coverage),
        }
    }

    fn visit_prepared_pair_analyses(
        &self,
        limits: Limits,
        visitor: &mut impl FnMut(Chunk, bool, &mut FlowCohortCoverage) -> Result<(u64, bool)>,
    ) -> Result<FlowCohortCoverage> {
        let mut coverage = FlowCohortCoverage::default();
        let mut previous_pair_id = 0_i64;

        // Pair IDs follow source, scope, and address order in the disk spool
        while let Some(pair) = self.next_pair_key(previous_pair_id)? {
            previous_pair_id = pair.id;
            let split = !fits(pair.records, pair.frame_bytes, limits)?;
            record_pair_start(&mut coverage, &pair, split)?;
            let (retained, complete) =
                self.analyze_pair(&pair, split, limits, &mut coverage, visitor)?;
            record_pair_result(&mut coverage, &pair, retained, complete)?;
        }

        Ok(coverage)
    }

    fn analyze_pair(
        &self,
        pair: &PairKey,
        split: bool,
        limits: Limits,
        coverage: &mut FlowCohortCoverage,
        visitor: &mut impl FnMut(Chunk, bool, &mut FlowCohortCoverage) -> Result<(u64, bool)>,
    ) -> Result<(u64, bool)> {
        let mut cursor = None;
        let mut retained = 0_u64;
        // A group that fits has at least two flows and needs exactly one chunk
        let mut complete = !split;
        loop {
            let chunk = self.next_pair_chunk(pair, cursor, limits)?;
            cursor = chunk.after;
            coverage.oversized_flows_skipped =
                add(coverage.oversized_flows_skipped, chunk.oversized_flows)?;
            let exhausted = chunk.exhausted;
            if chunk.flows.len() == 1 {
                coverage.singleton_chunks_skipped = add(coverage.singleton_chunks_skipped, 1)?;
            } else if !chunk.flows.is_empty() {
                let (chunk_retained, chunk_complete) = visitor(chunk, split, coverage)?;
                retained = add(retained, chunk_retained)?;
                complete &= chunk_complete;
            }
            if exhausted {
                break;
            }
        }
        Ok((retained, complete && retained == pair.records))
    }

    fn analyze_chunk<T>(
        &self,
        chunk: Chunk,
        split: bool,
        limits: Limits,
        coverage: &mut FlowCohortCoverage,
        replay: &mut impl FnMut(&[Flow], bool, u64) -> Result<Option<(BuildResult, u64, T)>>,
        visitor: &mut impl FnMut(FlowCohortAnalysis, Option<T>) -> Result<()>,
    ) -> Result<(u64, bool)> {
        let selected = chunk.records;
        let (result, packet_flow_ids, retained, state) = if let Some((result, retained, state)) =
            replay(&chunk.flows, split, selected)?
        {
            let packets = self.cohort_packet_map(&chunk.flows, selected)?;
            (result, packets, retained, Some(state))
        } else {
            // One ordered traversal builds the map while retaining the bounded frame prefix
            let (result, packets) =
                self.investigate_indexed_flows_with_packet_map(&chunk.flows, selected, limits)?;
            let retained = capture_summary_retained_records(&result)
                .ok_or_else(|| invalid("cohort analysis is missing its retained record count"))?;
            (result, packets, retained, None)
        };
        if retained > selected {
            return Err(invalid("cohort retained more records than it selected"));
        }
        let complete = result.complete && retained == selected;
        coverage.reanalyzed_flows =
            add(coverage.reanalyzed_flows, u64::try_from(chunk.flows.len())?)?;
        coverage.analysis_chunks = add(coverage.analysis_chunks, 1)?;
        if complete {
            coverage.complete_chunks = add(coverage.complete_chunks, 1)?;
        } else {
            coverage.incomplete_chunks = add(coverage.incomplete_chunks, 1)?;
        }
        visitor(
            FlowCohortAnalysis {
                member_flows: chunk.flows,
                packet_flow_ids,
                split,
                result,
            },
            state,
        )?;
        Ok((retained, complete))
    }

    fn cohort_packet_map(&self, flows: &[Flow], selected: u64) -> Result<Vec<(u32, i64)>> {
        // The planner has bounded each chunk by frame count, bytes and units
        // Recheck the membership independently of the replayed graph
        let mut packets = Vec::new();
        packets
            .try_reserve_exact(usize::try_from(selected)?)
            .map_err(|_| invalid("cohort packet map allocation failed"))?;
        for flow in flows {
            let mut seen = 0_u64;
            self.visit_flow_packets(flow.id, |packet| {
                if packet.source_id != flow.source_id
                    || packet.flow != Some(flow.id)
                    || seen >= flow.packets
                    || !(flow.first_packet..=flow.last_packet).contains(&packet.number)
                {
                    return Err(invalid("replayed cohort packet selection changed"));
                }
                packets.push((packet.number, flow.id));
                seen += 1;
                Ok(())
            })?;
            if seen != flow.packets {
                return Err(invalid("replayed cohort packet count changed"));
            }
        }
        packets.sort_unstable();
        if u64::try_from(packets.len())? != selected
            || packets
                .windows(2)
                .any(|pair| matches!(pair, [a, b] if a.0 == b.0))
        {
            return Err(invalid("replayed cohort packet map is inconsistent"));
        }
        Ok(packets)
    }

    fn prepare_pair_keys(&self) -> Result<()> {
        // Check every flow before grouping can hide a reversed endpoint or skip an invalid ID
        let (invalid_id, reversed): (bool, bool) = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM flows WHERE id<=0),
                    EXISTS(SELECT 1 FROM flows WHERE (a,ap)>(b,bp))",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if invalid_id {
            return Err(invalid("indexed flow IDs must be positive"));
        }
        if reversed {
            return Err(invalid("noncanonical indexed flow endpoints"));
        }

        // Select multi-flow pairs before joining packets so singleton flows never enter the spool
        let prepared = (|| {
            self.connection.execute_batch(PAIR_SPOOL_SQL)?;
            let incomplete: bool = self
                .connection
                .query_row(INCOMPLETE_PAIR_SQL, [], |row| row.get(0))?;
            if incomplete {
                return Err(invalid(
                    "indexed IP-pair cohort has incomplete flow metadata",
                ));
            }
            Ok(())
        })();
        if prepared.is_err() {
            let _ = self.connection.execute_batch(
                "DROP TABLE IF EXISTS temp.l2_workbench_ip_pair_groups; DROP TABLE IF EXISTS temp.l2_workbench_flow_stats;",
            );
        }
        prepared
    }

    fn next_pair_key(&self, after_id: i64) -> Result<Option<PairKey>> {
        let mut statement = self.connection.prepare_cached(
            "SELECT id,flows,records,frame_bytes FROM temp.l2_workbench_ip_pair_groups WHERE id>?1 ORDER BY id LIMIT 1",
        )?;
        let mut rows = statement.query([after_id])?;
        let key = if let Some(row) = rows.next()? {
            Some(PairKey {
                id: row.get(0)?,
                flows: u64::try_from(row.get::<_, i64>(1)?)?,
                records: u64::try_from(row.get::<_, i64>(2)?)?,
                frame_bytes: u64::try_from(row.get::<_, i64>(3)?)?,
            })
        } else {
            None
        };
        Ok(key)
    }

    fn next_pair_chunk(
        &self,
        pair: &PairKey,
        after: Option<FlowCursor>,
        limits: Limits,
    ) -> Result<Chunk> {
        // Read even invalid negative packet numbers on the first page, then seek by index
        let seek = if after.is_some() {
            "AND (flows.first_packet,flows.flow_id)>(?2,?3)"
        } else {
            ""
        };
        let mut statement = self.connection.prepare_cached(&format!(
            "SELECT flows.flow_id,flows.source_id,flows.protocol,flows.a,flows.ap,flows.b,
                    flows.bp,flows.first_packet,flows.last_packet,flows.packets,
                    flows.frame_bytes,flows.payload_bytes,flows.scope_value
             FROM temp.l2_workbench_ip_pair_groups groups
             JOIN temp.l2_workbench_flow_stats flows ON groups.source=flows.source
                 AND groups.scope=flows.scope AND groups.address_a=flows.a AND groups.address_b=flows.b
             WHERE groups.id=?1 {seek}
             ORDER BY flows.first_packet,flows.flow_id"
        ))?;
        let mut rows = match after {
            Some(cursor) => {
                statement.query(params![pair.id, cursor.first_packet, cursor.flow_id])?
            }
            None => statement.query([pair.id])?,
        };
        let mut chunk = Vec::new();
        let mut after = after;
        let mut bytes = 0_u64;
        let mut records = 0_u64;
        let mut oversized_flows = 0_u64;
        let mut exhausted = true;

        while let Some(row) = rows.next()? {
            let flow = super::flows::flow_row(row)?;
            let candidate_cursor = FlowCursor {
                first_packet: flow.first_packet,
                flow_id: flow.id,
            };
            let next_records = add(records, flow.packets)?;
            let next_bytes = add(bytes, flow.frame_bytes)?;
            if !fits(next_records, next_bytes, limits)? {
                // Only skip a flow if it cannot fit in an empty chunk
                if chunk.is_empty() {
                    after = Some(candidate_cursor);
                    oversized_flows = add(oversized_flows, 1)?;
                    continue;
                }
                exhausted = false;
                break;
            }
            records = next_records;
            bytes = next_bytes;
            after = Some(candidate_cursor);
            chunk.push(flow);
        }

        Ok(Chunk {
            flows: chunk,
            records,
            after,
            oversized_flows,
            exhausted,
        })
    }
}

fn record_pair_start(coverage: &mut FlowCohortCoverage, pair: &PairKey, split: bool) -> Result<()> {
    if pair.flows < 2 {
        return Err(invalid("indexed IP-pair cohort has fewer than two flows"));
    }
    coverage.multi_flow_groups = add(coverage.multi_flow_groups, 1)?;
    coverage.selected_records = add(coverage.selected_records, pair.records)?;
    if split {
        coverage.split_groups = add(coverage.split_groups, 1)?;
    }
    Ok(())
}

fn record_pair_result(
    coverage: &mut FlowCohortCoverage,
    pair: &PairKey,
    retained: u64,
    complete: bool,
) -> Result<()> {
    if retained > pair.records {
        return Err(invalid(
            "cohort retained more records than the group selected",
        ));
    }
    coverage.retained_records = add(coverage.retained_records, retained)?;
    coverage.omitted_records = add(coverage.omitted_records, pair.records - retained)?;
    if complete {
        coverage.complete_groups = add(coverage.complete_groups, 1)?;
    } else {
        coverage.incomplete_groups = add(coverage.incomplete_groups, 1)?;
    }
    Ok(())
}

fn fits(records: u64, bytes: u64, limits: Limits) -> Result<bool> {
    Ok(records <= limits.frames
        && records <= u64::try_from(limits.units)?
        && bytes <= u64::try_from(limits.bytes)?)
}

fn add(current: u64, increment: u64) -> Result<u64> {
    current
        .checked_add(increment)
        .ok_or_else(|| invalid("IP-pair cohort coverage count overflow"))
}
