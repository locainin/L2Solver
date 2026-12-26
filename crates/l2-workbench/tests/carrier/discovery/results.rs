use super::helpers::{budgeted_plan, discover_one, mapping, sample};
use crate::carrier::{TestResult, at};
use l2_workbench::carrier::discovery::results::{
    DiscoveryResultStore, ResultReadOptions, StoreOptions, StoredDiscoverySummary,
    discover_samples_to_store, replay_candidate,
};
use l2_workbench::carrier::discovery::{
    DiscoveryCandidate, DiscoveryPlan, DiscoverySample, Partition,
};
use sha2::{Digest, Sha256};
use std::{io, path::Path};

#[path = "../../../../../tests/fixtures/carrier_bit_planes.rs"]
mod carrier_bit_planes;

use carrier_bit_planes::printable_bit_planes as two_printable_planes;

const DEFAULT_STORE: StoreOptions = StoreOptions {
    max_output_bytes: 4096,
    max_disk_bytes: 4 * 1024 * 1024,
};

fn plan_for(phases: &[u8], max_candidates: usize, report_budget: usize) -> DiscoveryPlan {
    let mut plan = budgeted_plan(8, 0, 1024, 4096, report_budget);
    plan.phases = phases.to_vec();
    plan.max_candidates = max_candidates;
    plan
}

fn result_sample(bytes: &[u8]) -> TestResult<DiscoverySample<'_>> {
    let len = u64::try_from(bytes.len())?;
    Ok(sample(1, 7, 1, bytes, vec![mapping(0, 12, len)]))
}

fn open_store(dir: &Path) -> TestResult<DiscoveryResultStore> {
    DiscoveryResultStore::open(dir, DEFAULT_STORE.max_disk_bytes)
}

const fn read_opts(max_record: u64, max_page: u64) -> ResultReadOptions {
    ResultReadOptions {
        max_disk_bytes: DEFAULT_STORE.max_disk_bytes,
        max_record_bytes: max_record,
        max_page_bytes: max_page,
    }
}

fn open_db(dir: &Path) -> TestResult<rusqlite::Connection> {
    Ok(rusqlite::Connection::open(dir.join("results.sqlite"))?)
}

fn stored_candidates(
    samples: &[DiscoverySample<'_>],
    plan: &DiscoveryPlan,
) -> TestResult<(usize, bool, Vec<DiscoveryCandidate>)> {
    let dir = tempfile::tempdir()?;
    let summary = discover_samples_to_store(samples, plan, dir.path(), DEFAULT_STORE)?;
    let store = DiscoveryResultStore::open(dir.path(), summary.disk_budget_bytes)?;
    let rows = store.list_candidates(None, 32)?.rows;
    Ok((summary.candidate_count, summary.enumeration_complete, rows))
}

fn store_two_planes(
    report_budget: usize,
) -> TestResult<(
    tempfile::TempDir,
    Vec<u8>,
    DiscoveryPlan,
    StoredDiscoverySummary,
)> {
    let dir = tempfile::tempdir()?;
    let bytes = two_printable_planes()?;
    let plan = plan_for(&[0, 7], 8, report_budget);
    let summary =
        discover_samples_to_store(&[result_sample(&bytes)?], &plan, dir.path(), DEFAULT_STORE)?;
    Ok((dir, bytes.to_vec(), plan, summary))
}

fn partition_sha(candidate: &DiscoveryCandidate, partition: Partition) -> Option<&str> {
    let summary = match partition {
        Partition::Discovery => candidate.discovery.as_ref(),
        Partition::Control => candidate.control.as_ref(),
    };
    summary.and_then(|item| item.output_sha256.as_deref())
}

#[test]
fn competitor_counts_and_partition_hashes() -> TestResult {
    // Matching discovery digests increment competitor counts while distinct digests stay at 1
    let bytes = vec![0x80; 40];
    let plan = plan_for(&[0, 1, 7], 3, 4096);
    let (_, complete, cands) = stored_candidates(&[result_sample(&bytes)?], &plan)?;
    assert!(complete && cands.len() == 3);
    let hashes = (0..3)
        .map(|i| -> TestResult<_> {
            Ok(partition_sha(at(&cands, i)?, Partition::Discovery)
                .ok_or("missing discovery sha")?)
        })
        .collect::<TestResult<Vec<_>>>()?;
    assert_ne!(at(&hashes, 0)?, at(&hashes, 1)?);
    assert_eq!(at(&hashes, 1)?, at(&hashes, 2)?);
    let counts: Vec<_> = cands.iter().map(|c| c.competitor_count).collect();
    assert_eq!(counts, [1, 2, 2]);

    // Shared control digests do not conflate candidates with distinct discovery digests
    let control = vec![0x00; 40];
    let two_plan = plan_for(&[0, 7], 2, 4096);
    let pair_samples = [
        sample(1, 7, 1, &bytes, vec![mapping(0, 12, 40)]),
        sample(2, 7, 2, &control, vec![mapping(0, 52, 40)]),
    ];
    let (_, complete, pair) = stored_candidates(&pair_samples, &two_plan)?;
    assert!(complete && pair.len() == 2);
    let (first, second) = (at(&pair, 0)?, at(&pair, 1)?);
    assert_ne!(
        partition_sha(first, Partition::Discovery),
        partition_sha(second, Partition::Discovery)
    );
    assert_eq!(
        partition_sha(first, Partition::Control),
        partition_sha(second, Partition::Control)
    );
    assert_eq!((first.competitor_count, second.competitor_count), (1, 1));

    // Incomplete outputs produce zero competitors; partial enumeration retains evaluated counts
    let short = [0x80; 3];
    let (_, complete, empty) = stored_candidates(&[result_sample(&short)?], &two_plan)?;
    assert!(complete && empty.len() == 2);
    assert!(
        empty.iter().all(|c| {
            partition_sha(c, Partition::Discovery).is_none() && c.competitor_count == 0
        })
    );

    let partial_plan = plan_for(&[0, 1, 7], 2, 4096);
    let (count, complete, partial) = stored_candidates(&[result_sample(&control)?], &partial_plan)?;
    assert_eq!((count, complete, partial.len()), (2, false, 2));
    assert!(partial.iter().all(|c| c.competitor_count == 2));
    Ok(())
}

#[test]
fn late_printable_receipts_and_pagination_replay() -> TestResult {
    // Store retains late printable runs omitted by preview budget
    let (dir, bytes, plan, summary) = store_two_planes(900)?;
    assert!(!discover_one(&result_sample(&bytes)?, &plan)?.printable_runs_complete);
    let store = open_store(dir.path())?;
    assert_eq!(
        (summary.printable_run_count, summary.sample_receipt_count),
        (2, 1)
    );
    assert_eq!(store.summary().plan_sha256, summary.plan_sha256);
    for (id, text) in [(0, "EARLY"), (1, "LATER")] {
        let runs = store.printable_runs(id, Partition::Discovery, None, 8)?;
        assert_eq!(
            (runs.rows.len(), at(&runs.rows, 0)?.text.as_str()),
            (1, text)
        );
    }
    let receipt_page = store.sample_receipts(None, 1)?;
    let receipt = at(&receipt_page.rows, 0)?;
    let src_map = at(&receipt.mappings, 0)?;
    assert_eq!(
        (
            receipt.partition,
            src_map.range.offset,
            src_map.range.length
        ),
        (Partition::Discovery, 12, 40)
    );

    // Cursor pagination, output export, and replay enforce plan and sample identity
    let (page_dir, page_bytes, page_plan, page_summary) = store_two_planes(1)?;
    let page_samples = [result_sample(&page_bytes)?];
    let page_store = open_store(page_dir.path())?;
    let first_page = page_store.list_candidates(None, 1)?;
    assert_eq!(at(&first_page.rows, 0)?.id, 0);
    let next = first_page
        .next_after
        .ok_or("first candidate page has no cursor")?;
    let second_page = page_store.list_candidates(Some(next), 1)?;
    let second = at(&second_page.rows, 0)?;
    assert_eq!((second.id, page_summary.candidate_count), (1, 2));

    let mut exported = Vec::new();
    page_store.export_output(second.id, Partition::Discovery, &mut exported)?;
    assert_eq!(exported, b"LATER");
    let replay = replay_candidate(&page_samples, &page_plan, &page_store, second.id)?;
    assert_eq!(
        (replay.candidate_id, replay.matches_stored_output),
        (second.id, true)
    );

    let mut changed_plan = page_plan.clone();
    changed_plan.phases = vec![0];
    assert!(replay_candidate(&page_samples, &changed_plan, &page_store, second.id).is_err());
    let zeros = [0_u8; 40];
    assert!(
        replay_candidate(
            &[result_sample(&zeros)?],
            &page_plan,
            &page_store,
            second.id
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn store_schema_and_snapshot_isolation() -> TestResult {
    // Schema version 1 store remains readable even if optional index is dropped
    let (dir, _, _, _) = store_two_planes(4096)?;
    let db = open_db(dir.path())?;
    let index_count: usize = db.query_row(
        "SELECT COUNT(*) FROM sqlite_schema \
         WHERE type = 'index' AND name = 'candidates_discovery_sha256'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(index_count, 1);
    db.execute("DROP INDEX candidates_discovery_sha256", [])?;
    drop(db);

    let store = open_store(dir.path())?;
    assert_eq!(
        (store.summary().schema_version, store.candidate(0)?.id),
        (1, 0)
    );

    // Open store holds a snapshot lock that blocks concurrent writers
    let writer = open_db(dir.path())?;
    writer.busy_timeout(std::time::Duration::ZERO)?;
    let sql = "UPDATE candidates SET payload = payload || ' ' WHERE candidate_id = 0";
    assert!(writer.execute(sql, []).is_err());
    assert_eq!(store.candidate(0)?.id, 0);
    Ok(())
}

#[test]
fn store_budgets_and_integrity_limits() -> TestResult {
    // Disk budget prevents partial publication
    let small_dir = tempfile::tempdir()?;
    let bytes = two_printable_planes()?;
    let tiny = StoreOptions {
        max_output_bytes: 4096,
        max_disk_bytes: 4096,
    };
    let plan = plan_for(&[0, 7], 8, 1);
    assert!(
        discover_samples_to_store(&[result_sample(&bytes)?], &plan, small_dir.path(), tiny)
            .is_err()
    );
    assert!(DiscoveryResultStore::open(small_dir.path(), 4096).is_err());

    // Missing rows, oversized rows, and page-size limits are rejected on open or read
    let (missing_dir, _, _, _) = store_two_planes(900)?;
    open_db(missing_dir.path())?.execute("DELETE FROM printable_runs WHERE run_id = 1", [])?;
    assert!(open_store(missing_dir.path()).is_err());

    let (oversized_dir, _, _, _) = store_two_planes(900)?;
    open_db(oversized_dir.path())?.execute(
        "UPDATE printable_runs SET payload = zeroblob(32768) WHERE run_id = 0",
        [],
    )?;
    let opts = read_opts(4096, DEFAULT_STORE.max_disk_bytes);
    let err = DiscoveryResultStore::open_with_options(oversized_dir.path(), opts)
        .err()
        .ok_or("oversized row unexpectedly opened")?;
    assert!(err.to_string().contains("record exceeds"));

    let (page_dir, _, _, _) = store_two_planes(1)?;
    let page_opts = read_opts(DEFAULT_STORE.max_disk_bytes, 1);
    let page_store = DiscoveryResultStore::open_with_options(page_dir.path(), page_opts)?;
    let page_err = page_store
        .list_candidates(None, 1)
        .err()
        .ok_or("page exceeding its encoded-size budget was accepted")?;
    assert!(page_err.to_string().contains("record exceeds reader limit"));
    Ok(())
}

#[test]
fn large_output_streams_candidate_digest() -> TestResult {
    let dir = tempfile::tempdir()?;
    let bytes = vec![b'A'; 128 * 1024];
    let large_plan = budgeted_plan(1, 0, bytes.len(), bytes.len() * 10, 1);
    let opts = StoreOptions {
        max_output_bytes: 256 * 1024,
        max_disk_bytes: 2 * 1024 * 1024,
    };
    let summary =
        discover_samples_to_store(&[result_sample(&bytes)?], &large_plan, dir.path(), opts)?;
    let store = DiscoveryResultStore::open(dir.path(), summary.disk_budget_bytes)?;
    let candidate = store.candidate(0)?;
    let digest = partition_sha(&candidate, Partition::Discovery).ok_or("missing output digest")?;
    let mut writer = DigestWriter::default();
    let exported = store.export_output(0, Partition::Discovery, &mut writer)?;
    assert_eq!(
        (exported, writer.length, writer.finish()),
        (u64::try_from(bytes.len())?, bytes.len(), digest.to_owned())
    );
    Ok(())
}

#[derive(Default)]
struct DigestWriter {
    hasher: Sha256,
    length: usize,
}

impl DigestWriter {
    fn finish(self) -> String {
        l2_core::hex::encode_hex(&self.hasher.finalize())
    }
}

impl io::Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.hasher.update(bytes);
        self.length = self
            .length
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("test digest length overflowed"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
