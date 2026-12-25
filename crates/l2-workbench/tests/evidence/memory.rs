use super::{
    TestResult, assert_mem_limit, bytes_node, edge, encode_snapshot, node, snapshot_limits,
};
use l2_workbench::{
    evidence::{Case, EvidenceError, EvidenceStatus::Observed},
    job::{MemoryBudget, MemoryClass},
    sha256,
};
use serde_json::json;
use std::{
    io::{self, Read},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

#[path = "memory/working_set.rs"]
mod working_set;

fn restore_mem(graph: &[u8], pack: &[u8], budget: &MemoryBudget) -> Result<Case, EvidenceError> {
    Case::from_snapshot_with_memory(graph, pack, snapshot_limits(), budget).map(|(c, _)| c)
}

fn assert_denied_under_pressure<T>(
    case: &mut Case,
    budget: &MemoryBudget,
    leave: u64,
    op: impl FnOnce(&mut Case) -> Result<T, EvidenceError>,
) -> TestResult {
    let before = case.to_json()?;
    let used = budget.snapshot()?.used(MemoryClass::Case);
    let remaining = budget.snapshot()?.limit_bytes - budget.snapshot()?.used_bytes - leave;
    let blocker = budget.try_reserve(MemoryClass::Executor, remaining)?;
    assert_mem_limit(&op(case));
    assert_eq!(budget.snapshot()?.used(MemoryClass::Case), used);
    drop(blocker);
    assert_eq!(case.to_json()?, before);
    Ok(())
}

#[test]
fn case_charges_and_blob_policy_interact_cleanly_with_memory_budget() -> TestResult {
    let budget = MemoryBudget::new(1_000_000);
    let mut first = Case::with_memory_budget(&budget)?;
    bytes_node(&mut first, "first", b"body", json!({"label":"first"}))?;
    let first_bytes = first.charged_memory_bytes().ok_or("missing Case charge")?;
    let mut second = Case::with_memory_budget(&budget)?;
    bytes_node(&mut second, "second", b"different", json!({}))?;
    assert_eq!(first.charged_memory_bytes(), Some(first_bytes));
    assert_eq!(
        budget.snapshot()?.used_bytes,
        first_bytes
            + second
                .charged_memory_bytes()
                .ok_or("missing second charge")?
    );
    assert_eq!(Case::new().charged_memory_bytes(), None);
    drop((first, second));
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    assert!(matches!(
        Case::with_blob_limit_and_memory_budget(0, &budget),
        Err(EvidenceError::InvalidResourceLimit {
            field: "blob bytes"
        })
    ));
    let mut case = Case::with_blob_limit_and_memory_budget(4, &budget)?;
    assert_eq!(case.blob_byte_limit(), Some(4));
    case.add_blob(b"four")?;
    assert!(matches!(
        case.add_blob(b"other"),
        Err(EvidenceError::QuotaExceeded {
            field: "blob bytes",
            ..
        })
    ));
    assert!(budget.snapshot()?.used(MemoryClass::Case) >= 4);
    drop(case);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let zero = MemoryBudget::new(0);
    let mut empty = Case::with_blob_limit_and_memory_budget(4, &zero)?;
    assert_mem_limit(&empty.add_blob(b"one"));
    assert_eq!(empty.blobs(), []);
    Ok(())
}

#[test]
fn case_mutations_reject_pressure_before_mutating_state() -> TestResult {
    let budget = MemoryBudget::new(1_000_000);
    let mut case = Case::with_memory_budget(&budget)?;
    let source = case.add_source("a", "file", 0, &sha256(b""), None)?;
    assert!(budget.snapshot()?.used(MemoryClass::Case) > 0);
    let first = bytes_node(&mut case, "original", b"old", json!({"kind": "value"}))?;
    let second = node(&mut case, "second", json!({}))?;
    let before_blob = budget.snapshot()?.used_bytes;

    assert_denied_under_pressure(&mut case, &budget, 1, |c| {
        bytes_node(c, "new", b"four", json!({}))
    })?;
    assert_denied_under_pressure(&mut case, &budget, 1, |c| {
        c.add_limitation("bounded explanation")
    })?;
    assert_denied_under_pressure(&mut case, &budget, 0, |c| {
        c.rebind_source_label(&source, "longer-name.bin")
    })?;
    assert_denied_under_pressure(&mut case, &budget, 1, |c| {
        c.add_edge(edge(
            first,
            second,
            "related",
            Observed,
            "The nodes are related",
        ))
    })?;
    assert_denied_under_pressure(&mut case, &budget, 0, |c| c.validate())?;
    assert_denied_under_pressure(&mut case, &budget, 0, |c| c.try_clone())?;

    bytes_node(&mut case, "new", b"four", json!({}))?;
    assert!(budget.snapshot()?.used(MemoryClass::Case) >= before_blob + 4);
    case.rebind_source_label(&source, "longer-name.bin")?;
    let after = budget.snapshot()?.used(MemoryClass::Case);
    case.validate()?;
    assert_eq!(budget.snapshot()?.used(MemoryClass::Case), after);
    let cloned = case.try_clone()?;
    assert_eq!(cloned, case);
    assert!(!case.identity().identifies(&cloned));
    assert!(budget.snapshot()?.used(MemoryClass::Case) > after);
    drop(cloned);
    assert_eq!(budget.snapshot()?.used(MemoryClass::Case), after);
    drop(case);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn failed_transactions_and_exhausted_checkpoints_handle_memory_cleanly() -> TestResult {
    let budget = MemoryBudget::new(1_000_000);
    let mut case = Case::with_memory_budget(&budget)?;
    bytes_node(&mut case, "original", b"old", json!({}))?;
    let before = budget.snapshot()?.used(MemoryClass::Case);
    let mut after = 0;
    for iteration in 0..2 {
        let res = case.transaction(|c| {
            bytes_node(c, "temporary", b"discarded", json!({}))?;
            Err::<(), _>(EvidenceError::InvalidSourceRange)
        });
        assert_eq!(res, Err(EvidenceError::InvalidSourceRange));
        assert_eq!(case.resource_usage().blob_bytes, 3);
        let used = budget.snapshot()?.used(MemoryClass::Case);
        if iteration == 0 {
            assert!(used >= before);
            after = used;
        } else {
            assert_eq!(used, after);
        }
    }
    drop(case);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let zero = MemoryBudget::new(0);
    let mut empty = Case::with_memory_budget(&zero)?;
    let mut ran = false;
    assert_mem_limit(&empty.transaction(|_| {
        ran = true;
        Ok::<(), EvidenceError>(())
    }));
    assert!(!ran && zero.snapshot()?.used_bytes == 0);
    Ok(())
}

struct CountingInput<R> {
    input: R,
    reads: Arc<AtomicUsize>,
}

impl<R: Read> Read for CountingInput<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.input.read(output)
    }
}

#[test]
fn snapshot_restore_buffers_and_failures_obey_memory_budget() -> TestResult {
    let mut original = Case::new();
    bytes_node(
        &mut original,
        "content",
        b"snapshot contents",
        json!({"sample":1}),
    )?;
    let limits = snapshot_limits();
    let (graph, pack) = encode_snapshot(&original, limits)?;

    let budget = MemoryBudget::new(1_000_000);
    let restored = restore_mem(&graph, &pack, &budget)?;
    assert_eq!(restored, original);
    assert!(
        budget.snapshot()?.used(MemoryClass::Case) >= u64::try_from(b"snapshot contents".len())?
    );
    drop(restored);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // Truncated pack releases all reader and partial Case charges
    let shortened = pack.get(..pack.len() - 1).ok_or("expected nonempty pack")?;
    assert!(restore_mem(&graph, shortened, &budget).is_err());
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // Tight budgets fail before reading input or allocating record buffers
    let reads = Arc::new(AtomicUsize::new(0));
    let counting = CountingInput {
        input: &b""[..],
        reads: Arc::clone(&reads),
    };
    let tiny = MemoryBudget::new(1);
    assert_mem_limit(&restore_mem(&graph, &pack, &tiny));
    assert_mem_limit(&Case::from_snapshot_with_memory(
        counting,
        &b""[..],
        limits,
        &tiny,
    ));
    assert_eq!(
        (reads.load(Ordering::SeqCst), tiny.snapshot()?.used_bytes),
        (0, 0)
    );

    let (empty_graph, empty_pack) = encode_snapshot(&Case::new(), limits)?;
    let reader_only = MemoryBudget::new(2 * 16 * 1024);
    assert_mem_limit(&restore_mem(&empty_graph, &empty_pack, &reader_only));
    assert_eq!(reader_only.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn concurrent_cases_share_one_bound_and_reject_unsorted_duplicate_aliases() -> TestResult {
    let probe_budget = MemoryBudget::new(1_000_000);
    let mut probe = Case::with_memory_budget(&probe_budget)?;
    node(&mut probe, "initial", json!({}))?;
    let baseline = probe_budget.snapshot()?.used(MemoryClass::Case);
    node(&mut probe, "extra", json!({"payload": "x".repeat(64)}))?;
    let growth = probe_budget.snapshot()?.used(MemoryClass::Case) - baseline;

    let budget = MemoryBudget::new(2 * baseline + growth);
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let mut case = Case::with_memory_budget(&budget)?;
        node(&mut case, "initial", json!({}))?;
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let admitted = node(&mut case, "extra", json!({"payload": "x".repeat(64)})).is_ok();
            barrier.wait();
            admitted
        }));
    }
    let mut admitted = 0;
    for handle in handles {
        admitted += usize::from(handle.join().map_err(|_| "worker panicked")?);
    }
    assert_eq!(admitted, 1);
    assert!(budget.snapshot()?.peak_bytes <= 2 * baseline + growth);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let mut case = Case::new();
    case.add_source("source.bin", "file", 0, &sha256(b""), None)?;
    let mut doc = serde_json::to_value(&case)?;
    doc.pointer_mut("/sources/0")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("expected source fields")?
        .insert(
            "aliases".to_owned(),
            json!(["second.bin", "first.bin", "second.bin"]),
        );
    assert!(matches!(
        Case::from_json(&serde_json::to_vec(&doc)?),
        Err(EvidenceError::InvalidText {
            field: "duplicate source alias"
        })
    ));
    Ok(())
}
