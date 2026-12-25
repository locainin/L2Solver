//! Streaming result-store publication through the shared discovery engine

use super::super::engine;
use super::super::model::{
    DiscoveryCandidate, DiscoveryError, DiscoveryIdentity, DiscoveryPlan, DiscoveryReport,
    DiscoverySample, DiscoverySampleReceipt, Partition, PrintableRun,
};
use super::{
    integrity::{invalid_store, partition_name, put_metadata, store_error, writer_content_digest},
    model::{RESULTS_FILE, RESULTS_SCHEMA, StoreOptions, StoredDiscoverySummary},
};
use crate::store::paths::Directory;
use rusqlite::{Connection, OpenFlags, params};
use std::{error::Error, fs, fs::File, path::Path};

/// Discover samples through the shared engine and publish all result receipts into a new store
///
/// `directory` must be a new or empty staging directory. The destination database is created
/// with no-overwrite semantics; a caller can atomically publish the directory after success
///
/// # Errors
/// Rejects invalid input, exhausted budgets, existing result files, and storage failures
pub fn discover_samples_to_store(
    samples: &[DiscoverySample<'_>],
    plan: &DiscoveryPlan,
    directory: &Path,
    options: StoreOptions,
) -> Result<StoredDiscoverySummary, Box<dyn Error>> {
    let mut writer = StoreWriter::create(directory, options)?;
    let report =
        engine::discover_with_identity(samples, plan, None, Vec::new(), Some(&mut writer))?;
    writer.finish(&report)
}

const COMPETITOR_UPDATE_BATCH: usize = 64;

struct CompetitorUpdate {
    candidate_id: usize,
    previous_len: usize,
    encoded: String,
    encoded_digest: String,
}

pub(in crate::carrier::discovery) struct StoreWriter {
    connection: Connection,
    directory: Directory,
    options: StoreOptions,
    logical_bytes: u64,
    output_bytes: u64,
    candidate_count: usize,
    printable_run_count: usize,
    sample_receipt_count: usize,
    plan_sha256: String,
    identity: Option<DiscoveryIdentity>,
    omitted_empty_sample_ids: Vec<u64>,
}

impl StoreWriter {
    pub(in crate::carrier::discovery) fn create(
        directory: &Path,
        options: StoreOptions,
    ) -> Result<Self, Box<dyn Error>> {
        if options.max_output_bytes == 0 || options.max_disk_bytes == 0 {
            return Err(invalid_store("output and disk budgets must be positive"));
        }
        let directory = Directory::open(directory)?;
        let path = directory.path().join(RESULTS_FILE);
        File::create_new(&path)?;
        let database_path = fs::canonicalize(path)?;
        let connection = Connection::open_with_flags(
            database_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let page_size: u64 = connection.query_row("PRAGMA page_size", [], |row| row.get(0))?;
        let maximum_pages = options.max_disk_bytes / page_size;
        if maximum_pages == 0 {
            return Err(invalid_store(
                "result disk budget is smaller than one SQLite page",
            ));
        }
        let maximum_pages = i64::try_from(maximum_pages.min(4_294_967_294))?;
        connection.pragma_update(None, "max_page_count", maximum_pages)?;
        connection.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=FULL;
             CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE sample_receipts(sample_id INTEGER PRIMARY KEY, payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL);
             CREATE TABLE candidates(candidate_id INTEGER PRIMARY KEY, payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL, discovery_sha256 TEXT, control_sha256 TEXT);
             CREATE INDEX candidates_discovery_sha256 ON candidates(discovery_sha256);
             CREATE TABLE printable_runs(run_id INTEGER PRIMARY KEY, candidate_id INTEGER NOT NULL, partition TEXT NOT NULL, payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL);
             CREATE INDEX printable_runs_page ON printable_runs(candidate_id, partition, run_id);
             CREATE TABLE outputs(id INTEGER PRIMARY KEY, candidate_id INTEGER NOT NULL, partition TEXT NOT NULL, unit_index INTEGER NOT NULL, payload BLOB NOT NULL, payload_sha256 TEXT NOT NULL, UNIQUE(candidate_id, partition, unit_index));
             INSERT INTO metadata(key, value) VALUES('schema_version', '1'), ('complete', '0');
             BEGIN IMMEDIATE;",
        )?;
        Ok(Self {
            connection,
            directory,
            options,
            logical_bytes: 2,
            output_bytes: 0,
            candidate_count: 0,
            printable_run_count: 0,
            sample_receipt_count: 0,
            plan_sha256: String::new(),
            identity: None,
            omitted_empty_sample_ids: Vec::new(),
        })
    }

    pub(in crate::carrier::discovery) fn finish(
        mut self,
        report: &DiscoveryReport,
    ) -> Result<StoredDiscoverySummary, Box<dyn Error>> {
        let identity = self
            .identity
            .take()
            .ok_or_else(|| invalid_store("result store did not receive source identity"))?;
        // Write each shared output group once before hashing instead of per candidate insertion
        self.finalize_competitor_counts()?;
        let mut summary = StoredDiscoverySummary {
            schema_version: RESULTS_SCHEMA,
            plan_sha256: self.plan_sha256.clone(),
            identity,
            sample_receipt_count: self.sample_receipt_count,
            omitted_empty_sample_ids: std::mem::take(&mut self.omitted_empty_sample_ids),
            parameter_space_size: report.parameter_space_size,
            input_bytes: report.input_bytes,
            input_budget_bytes: report.input_budget_bytes,
            attempted_parameters: report.attempted_parameters,
            attempted_transforms: report.attempted_transforms,
            work_bytes: report.work_bytes,
            work_budget_bytes: report.work_budget_bytes,
            candidate_budget: report.candidate_budget,
            output_bytes: self.output_bytes,
            output_budget_bytes: self.options.max_output_bytes,
            disk_budget_bytes: self.options.max_disk_bytes,
            candidate_count: self.candidate_count,
            printable_run_count: self.printable_run_count,
            enumeration_complete: report.enumeration_complete,
            limits: report.limits.clone(),
            result_sha256: "0".repeat(64),
        };
        // Include the final metadata records in the logical budget before publishing them
        self.add_logical_bytes(serde_json::to_vec(&summary)?.len())
            .map_err(store_error)?;
        self.add_logical_bytes(1).map_err(store_error)?;
        summary.result_sha256 =
            writer_content_digest(&self.connection, &summary, self.options.max_disk_bytes)?;
        put_metadata(&self.connection, "summary", &summary)?;
        put_metadata(&self.connection, "complete", &1_u8)?;
        self.check_database_size()?;
        self.connection.execute_batch("COMMIT;")?;
        File::open(self.directory.path().join(RESULTS_FILE))?.sync_all()?;
        self.directory.sync()?;
        Ok(summary)
    }

    fn check_database_size(&self) -> Result<(), Box<dyn Error>> {
        let pages: u64 = self
            .connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))?;
        let page_size: u64 = self
            .connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))?;
        let size = pages
            .checked_mul(page_size)
            .ok_or_else(|| invalid_store("result database size overflowed"))?;
        if size > self.options.max_disk_bytes {
            return Err(invalid_store("result database exceeded its disk budget"));
        }
        Ok(())
    }

    fn add_logical_bytes(&mut self, bytes: usize) -> Result<(), DiscoveryError> {
        self.logical_bytes = self
            .logical_bytes
            .checked_add(u64::try_from(bytes).map_err(|_| store_error("result size overflowed"))?)
            .ok_or_else(|| store_error("result size overflowed"))?;
        if self.logical_bytes > self.options.max_disk_bytes {
            return Err(store_error("result rows exceeded the disk budget"));
        }
        Ok(())
    }

    fn replace_logical_bytes(
        &mut self,
        previous_bytes: usize,
        updated_bytes: usize,
    ) -> Result<(), DiscoveryError> {
        self.logical_bytes = self
            .logical_bytes
            .checked_sub(u64::try_from(previous_bytes).map_err(store_error)?)
            .ok_or_else(|| store_error("result size accounting underflowed"))?;
        self.add_logical_bytes(updated_bytes)
    }

    fn insert_receipt(&mut self, receipt: &DiscoverySampleReceipt) -> Result<(), DiscoveryError> {
        let payload = serde_json::to_string(receipt).map_err(store_error)?;
        self.add_logical_bytes(payload.len())?;
        let digest = crate::sha256(payload.as_bytes());
        self.connection
            .execute(
                "INSERT INTO sample_receipts(sample_id, payload, payload_sha256) VALUES(?1, ?2, ?3)",
                params![receipt.sample_id, payload, digest],
            )
            .map_err(store_error)?;
        Ok(())
    }

    fn insert_output(
        &mut self,
        candidate_id: usize,
        partition: Partition,
        unit_index: usize,
        bytes: &[u8],
    ) -> Result<(), DiscoveryError> {
        let length = u64::try_from(bytes.len()).map_err(store_error)?;
        self.output_bytes = self
            .output_bytes
            .checked_add(length)
            .ok_or_else(|| store_error("transformed output size overflowed"))?;
        if self.output_bytes > self.options.max_output_bytes {
            return Err(store_error("transformed output exceeded its output budget"));
        }
        self.add_logical_bytes(bytes.len())?;
        self.connection
            .execute(
                "INSERT INTO outputs(candidate_id, partition, unit_index, payload, payload_sha256) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![candidate_id, partition_name(partition), unit_index, bytes, crate::sha256(bytes)],
            )
            .map_err(store_error)?;
        Ok(())
    }

    fn insert_printable_run(&mut self, run: &PrintableRun) -> Result<(), DiscoveryError> {
        let payload = serde_json::to_string(run).map_err(store_error)?;
        self.add_logical_bytes(payload.len())?;
        self.connection
            .execute(
                "INSERT INTO printable_runs(run_id, candidate_id, partition, payload, payload_sha256) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![run.run_id, run.candidate_id, partition_name(run.partition), payload, crate::sha256(payload.as_bytes())],
            )
            .map_err(store_error)?;
        self.printable_run_count = self
            .printable_run_count
            .checked_add(1)
            .ok_or_else(|| store_error("printable-run count overflowed"))?;
        Ok(())
    }

    fn insert_candidate(&mut self, candidate: &DiscoveryCandidate) -> Result<(), DiscoveryError> {
        let mut candidate = candidate.clone();
        let discovery_sha = candidate
            .discovery
            .as_ref()
            .and_then(|summary| summary.output_sha256.clone());
        let control_sha = candidate
            .control
            .as_ref()
            .and_then(|summary| summary.output_sha256.clone());
        // A stored candidate enters its discovery-output group before final group sizes are known
        candidate.competitor_count = usize::from(discovery_sha.is_some());
        let payload = serde_json::to_string(&candidate).map_err(store_error)?;
        self.add_logical_bytes(payload.len())?;
        self.connection
            .execute(
                "INSERT INTO candidates(candidate_id, payload, payload_sha256, discovery_sha256, control_sha256) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![candidate.id, payload, crate::sha256(payload.as_bytes()), discovery_sha, control_sha],
            )
            .map_err(store_error)?;
        self.candidate_count = self
            .candidate_count
            .checked_add(1)
            .ok_or_else(|| store_error("candidate count overflowed"))?;
        Ok(())
    }

    fn next_competitor_group_batch(
        &self,
        after_digest: Option<&str>,
    ) -> Result<Vec<(String, usize)>, Box<dyn Error>> {
        let limit = i64::try_from(COMPETITOR_UPDATE_BATCH)?;
        let mut groups = Vec::with_capacity(COMPETITOR_UPDATE_BATCH);
        if let Some(cursor) = after_digest {
            let mut statement = self.connection.prepare_cached(
                "SELECT discovery_sha256, COUNT(*) FROM candidates \
                 WHERE discovery_sha256 IS NOT NULL AND discovery_sha256 > ?1 \
                 GROUP BY discovery_sha256 HAVING COUNT(*) > 1 \
                 ORDER BY discovery_sha256 LIMIT ?2",
            )?;
            let mut rows = statement.query(params![cursor, limit])?;
            while let Some(row) = rows.next()? {
                groups.push((row.get::<_, String>(0)?, row.get::<_, usize>(1)?));
            }
        } else {
            let mut statement = self.connection.prepare_cached(
                "SELECT discovery_sha256, COUNT(*) FROM candidates \
                 WHERE discovery_sha256 IS NOT NULL \
                 GROUP BY discovery_sha256 HAVING COUNT(*) > 1 \
                 ORDER BY discovery_sha256 LIMIT ?1",
            )?;
            let mut rows = statement.query([limit])?;
            while let Some(row) = rows.next()? {
                groups.push((row.get::<_, String>(0)?, row.get::<_, usize>(1)?));
            }
        }
        Ok(groups)
    }

    fn finalize_competitor_group(
        &mut self,
        discovery_digest: &str,
        competitor_count: usize,
        updates: &mut Vec<CompetitorUpdate>,
    ) -> Result<(), Box<dyn Error>> {
        let limit = i64::try_from(COMPETITOR_UPDATE_BATCH)?;
        // Candidate IDs are non-negative integers so -1 starts before candidate_id 0
        let mut after_candidate_id: i64 = -1;
        loop {
            updates.clear();
            {
                let mut select_stmt = self.connection.prepare_cached(
                    "SELECT candidate_id, payload FROM candidates \
                     WHERE discovery_sha256 = ?1 AND candidate_id > ?2 \
                     ORDER BY candidate_id LIMIT ?3",
                )?;
                let mut rows =
                    select_stmt.query(params![discovery_digest, after_candidate_id, limit])?;
                while let Some(row) = rows.next()? {
                    let candidate_id = row.get::<_, usize>(0)?;
                    let payload = row.get::<_, String>(1)?;
                    let mut candidate: DiscoveryCandidate = serde_json::from_str(&payload)?;
                    candidate.competitor_count = competitor_count;
                    let encoded = serde_json::to_string(&candidate)?;
                    let encoded_digest = crate::sha256(encoded.as_bytes());
                    updates.push(CompetitorUpdate {
                        candidate_id,
                        previous_len: payload.len(),
                        encoded,
                        encoded_digest,
                    });
                }
            }
            let Some(last) = updates.last() else {
                break;
            };
            let last_candidate_id = i64::try_from(last.candidate_id)?;
            let batch_full = updates.len() == COMPETITOR_UPDATE_BATCH;
            for update in updates.iter() {
                self.replace_logical_bytes(update.previous_len, update.encoded.len())
                    .map_err(store_error)?;
            }
            {
                let mut update_stmt = self.connection.prepare_cached(
                    "UPDATE candidates SET payload = ?1, payload_sha256 = ?2 WHERE candidate_id = ?3",
                )?;
                for update in updates.drain(..) {
                    update_stmt.execute(params![
                        update.encoded,
                        update.encoded_digest,
                        update.candidate_id
                    ])?;
                }
            }
            if !batch_full {
                break;
            }
            after_candidate_id = last_candidate_id;
        }
        Ok(())
    }

    fn finalize_competitor_counts(&mut self) -> Result<(), Box<dyn Error>> {
        let mut after_digest: Option<String> = None;
        let mut updates = Vec::with_capacity(COMPETITOR_UPDATE_BATCH);
        loop {
            let groups = self.next_competitor_group_batch(after_digest.as_deref())?;
            if groups.is_empty() {
                break;
            }
            let batch_full = groups.len() == COMPETITOR_UPDATE_BATCH;
            after_digest = groups.last().map(|(digest, _)| digest.clone());
            for (digest, count) in groups {
                self.finalize_competitor_group(&digest, count, &mut updates)?;
            }
            if !batch_full {
                break;
            }
        }
        Ok(())
    }
}

impl engine::DiscoveryResultSink for StoreWriter {
    fn begin(
        &mut self,
        plan: &DiscoveryPlan,
        identity: &DiscoveryIdentity,
        omitted: &[u64],
        _input_bytes: usize,
        _parameter_space_size: usize,
    ) -> Result<(), DiscoveryError> {
        let plan_bytes = serde_json::to_vec(plan).map_err(store_error)?;
        self.plan_sha256 = crate::sha256(&plan_bytes);
        let plan_document = String::from_utf8(plan_bytes).map_err(store_error)?;
        let encoded_plan = serde_json::to_vec(&plan_document).map_err(store_error)?;
        self.add_logical_bytes(encoded_plan.len())?;
        put_metadata(&self.connection, "plan", &plan_document).map_err(store_error)?;
        self.identity = Some(identity.clone());
        let mut omitted_ids = Vec::new();
        omitted_ids
            .try_reserve_exact(omitted.len())
            .map_err(store_error)?;
        omitted_ids.extend_from_slice(omitted);
        self.omitted_empty_sample_ids = omitted_ids;
        Ok(())
    }

    fn sample_receipt(&mut self, receipt: &DiscoverySampleReceipt) -> Result<(), DiscoveryError> {
        self.insert_receipt(receipt)?;
        self.sample_receipt_count = self
            .sample_receipt_count
            .checked_add(1)
            .ok_or_else(|| store_error("sample receipt count overflowed"))?;
        Ok(())
    }

    fn output(
        &mut self,
        candidate_id: usize,
        partition: Partition,
        unit_index: usize,
        bytes: &[u8],
    ) -> Result<(), DiscoveryError> {
        self.insert_output(candidate_id, partition, unit_index, bytes)
    }

    fn printable_run(&mut self, run: &PrintableRun) -> Result<(), DiscoveryError> {
        self.insert_printable_run(run)
    }

    fn candidate(&mut self, candidate: &DiscoveryCandidate) -> Result<(), DiscoveryError> {
        self.insert_candidate(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COMPETITOR_UPDATE_BATCH, DiscoveryCandidate, DiscoveryPlan, DiscoverySample, StoreOptions,
        StoreWriter, discover_samples_to_store,
    };
    use crate::{
        carrier::{
            Ambiguity,
            discovery::{DiscoveryMapping, DiscoveryResultStore, ResetMode, SampleOrder},
        },
        derivation::BitRemainder,
        evidence::SourceRange,
    };

    fn seed_candidate_template(
        opts: StoreOptions,
    ) -> Result<DiscoveryCandidate, Box<dyn std::error::Error>> {
        let seed_dir = tempfile::tempdir()?;
        let bytes = [0xAA_u8; 16];
        let sample = DiscoverySample {
            id: 1,
            session_id: 1,
            sequence: 1,
            source_scope: "scope".to_owned(),
            direction: "dir".to_owned(),
            local_identity: "local".to_owned(),
            bytes: &bytes,
            mappings: vec![DiscoveryMapping {
                offset: 0,
                range: SourceRange {
                    source: format!("sha256:{}", crate::sha256(&bytes)),
                    packet: Some(1),
                    offset: 0,
                    length: bytes.len() as u64,
                },
            }],
            ambiguity: Ambiguity::None,
        };
        let plan = DiscoveryPlan {
            widths: vec![8],
            phases: vec![0],
            start_offsets: vec![0],
            reset_modes: vec![ResetMode::PerSample],
            sample_orders: vec![SampleOrder::InputOrder],
            remainder: BitRemainder::Drop,
            constraints: Vec::new(),
            max_input_bytes: 4096,
            max_work_bytes: 1024 * 1024,
            max_candidates: 4,
            minimum_printable_run_bytes: 4,
            max_report_bytes: 64 * 1024,
        };
        discover_samples_to_store(&[sample], &plan, seed_dir.path(), opts)?;
        DiscoveryResultStore::open(seed_dir.path(), opts.max_disk_bytes)?.candidate(0)
    }

    #[test]
    fn finalize_competitor_counts_paginates_groups_and_candidates()
    -> Result<(), Box<dyn std::error::Error>> {
        let opts = StoreOptions {
            max_output_bytes: 1024 * 1024,
            max_disk_bytes: 4 * 1024 * 1024,
        };
        let template = seed_candidate_template(opts)?;
        let dir = tempfile::tempdir()?;
        let mut writer = StoreWriter::create(dir.path(), opts)?;
        let mut next_id = 0_usize;

        // Exceed COMPETITOR_UPDATE_BATCH candidates inside a single competing group
        let big_group_size = COMPETITOR_UPDATE_BATCH + 6;
        let big_digest = crate::sha256(b"big-group");
        for _ in 0..big_group_size {
            let mut candidate = template.clone();
            candidate.id = next_id;
            if let Some(discovery) = candidate.discovery.as_mut() {
                discovery.output_sha256 = Some(big_digest.clone());
            }
            writer.insert_candidate(&candidate)?;
            next_id += 1;
        }

        // Exceed COMPETITOR_UPDATE_BATCH distinct competing groups to exercise outer pagination
        let extra_groups = COMPETITOR_UPDATE_BATCH + 2;
        for group_index in 0..extra_groups {
            let group_digest = crate::sha256(format!("pair-group-{group_index}").as_bytes());
            for _ in 0..2 {
                let mut candidate = template.clone();
                candidate.id = next_id;
                if let Some(discovery) = candidate.discovery.as_mut() {
                    discovery.output_sha256 = Some(group_digest.clone());
                }
                writer.insert_candidate(&candidate)?;
                next_id += 1;
            }
        }

        // Keep one unique candidate that must remain at competitor_count == 1
        let singleton_id = next_id;
        let mut singleton = template;
        singleton.id = singleton_id;
        if let Some(discovery) = singleton.discovery.as_mut() {
            discovery.output_sha256 = Some(crate::sha256(b"singleton"));
        }
        writer.insert_candidate(&singleton)?;

        writer.finalize_competitor_counts()?;

        let mut stmt = writer.connection.prepare(
            "SELECT candidate_id, payload, payload_sha256 FROM candidates ORDER BY candidate_id",
        )?;
        let mut rows = stmt.query([])?;
        let mut checked = 0_usize;
        while let Some(row) = rows.next()? {
            let id = row.get::<_, usize>(0)?;
            let payload = row.get::<_, String>(1)?;
            let stored_sha = row.get::<_, String>(2)?;
            assert_eq!(crate::sha256(payload.as_bytes()), stored_sha);
            let parsed: DiscoveryCandidate = serde_json::from_str(&payload)?;
            let expected = if id < big_group_size {
                big_group_size
            } else if id < singleton_id {
                2
            } else {
                1
            };
            assert_eq!(parsed.competitor_count, expected);
            checked += 1;
        }
        assert_eq!(checked, singleton_id + 1);
        Ok(())
    }
}
