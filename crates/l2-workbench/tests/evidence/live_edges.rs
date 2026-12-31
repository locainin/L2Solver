use super::{Case, Edge, EvidenceError, RetainedEdge, SPILL_AT};
use crate::evidence::{CaseSnapshotLimits, EvidenceStatus};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn link(id: usize) -> Edge {
    Edge {
        from: 1,
        to: if id.is_multiple_of(2) { 2 } else { 3 },
        relation: "contains".into(),
        reason: "ordered evidence".into(),
        status: EvidenceStatus::Observed,
    }
}

fn filled() -> Result<Case, EvidenceError> {
    let mut case = Case::new();
    for kind in ["left", "right", "other"] {
        case.add_node(kind, None, Vec::new(), json!({}))?;
    }
    for id in 0..=SPILL_AT {
        case.add_edge(link(id))?;
    }
    Ok(case)
}

#[test]
fn spilled_lookups_reuse_index_plans() -> TestResult {
    use rusqlite::StatementStatus;

    let mut case = filled()?;
    for to in [2, 3, 1] {
        assert_eq!(
            case.has_edge(1, to, "contains", EvidenceStatus::Observed)?,
            to != 1
        );
        assert_eq!(
            case.contains_exact_edge(
                1,
                to,
                "contains",
                EvidenceStatus::Observed,
                "ordered evidence"
            )?,
            to != 1
        );
        assert!(case.mapping_receipts(to)?.is_empty());
    }
    let store = case.edges.spill.as_mut().ok_or("no spill")?;
    let db = store.db.get_mut().map_err(|_| "locked")?;
    for sql in [super::BY_REASON, super::BY_PAIR, super::BY_WITNESS] {
        let stmt = db.prepare_cached(sql)?;
        assert!(stmt.get_status(StatementStatus::Run) >= 3);
        assert_eq!(stmt.get_status(StatementStatus::FullscanStep), 0);
        assert_eq!(stmt.get_status(StatementStatus::RePrepare), 0);
    }
    Ok(())
}

#[test]
fn failed_spill_append_keeps_the_previous_group_and_snapshot() -> TestResult {
    let mut case = filled()?;
    let prefix = case.checkpoint_prefix()?;
    let count = case.edge_count();
    let slots = case.edge_slots();
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage.db.get_mut().map_err(|_| "locked")?.execute_batch(
        "CREATE TRIGGER reject_write BEFORE INSERT ON links
         BEGIN SELECT RAISE(ABORT, 'injected journal write failure'); END;",
    )?;
    assert_eq!(
        case.add_edge(link(count)),
        Err(EvidenceError::RelationshipStorage)
    );
    assert_eq!((case.edge_count(), case.edge_slots()), (count, slots));
    assert!(prefix.matches(&case)?);
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage
        .db
        .get_mut()
        .map_err(|_| "locked")?
        .execute_batch("DROP TRIGGER reject_write")?;
    case.add_edge(link(count))?;
    assert_eq!((case.edge_count(), case.edge_slots()), (count + 1, slots));
    let mut graph = Vec::new();
    let mut pack = Vec::new();
    let limits = CaseSnapshotLimits::new(64 << 20, 64 << 20);
    case.write_snapshot(&mut graph, &mut pack, limits)?;
    let (restored, _) = Case::from_snapshot(graph.as_slice(), pack.as_slice(), limits)?;
    assert_eq!(case, restored);
    assert!(prefix.matches(&restored)?);
    let json = case.to_json()?;
    assert_eq!(case, Case::from_json(&json)?);
    assert_eq!(case.edges()?.last(), Some(&RetainedEdge::from(link(count))));
    Ok(())
}

#[test]
fn damaged_spill_rows_fail_membership_paging_and_validation() -> TestResult {
    let mut case = filled()?;
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage.db.get_mut().map_err(|_| "locked")?.execute_batch(
        "UPDATE links SET digest=zeroblob(32) WHERE position=(SELECT MAX(position) FROM links)",
    )?;
    assert_eq!(
        case.has_edge(1, 2, "contains", EvidenceStatus::Observed),
        Err(EvidenceError::RelationshipStorage)
    );
    let mut pages = case.edge_pages(SPILL_AT, None);
    assert!(pages.next().is_some_and(|page| page.is_err()));
    assert!(pages.next().is_none());
    assert_eq!(case.validate(), Err(EvidenceError::RelationshipStorage));
    assert!(case.to_json().is_err());
    assert!(crate::query::select(&case, &crate::query::Selector::default()).is_err());
    assert!(case.checkpoint_prefix().is_err());
    Ok(())
}

#[test]
fn full_journal_rolls_back_only_the_uncommitted_suffix() -> TestResult {
    let mut case = filled()?;
    let prefix = case.checkpoint_prefix()?;
    let count = case.edge_count();
    let slots = case.edge_slots();
    let db = case
        .edges
        .spill
        .as_mut()
        .ok_or("no spill")?
        .db
        .get_mut()
        .map_err(|_| "locked")?;
    let pages: u32 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    db.pragma_update(None, "max_page_count", pages)?;
    let mut changed = link(count);
    changed.reason = "X".repeat(512);
    let result = case.transaction(|case| {
        for _ in 0..1024 {
            case.add_edge(changed.clone())?;
        }
        Ok::<_, EvidenceError>(())
    });
    assert_eq!(result, Err(EvidenceError::RelationshipStorage));
    assert_eq!((case.edge_count(), case.edge_slots()), (count, slots));
    assert!(prefix.matches(&case)?);
    assert!(!case.contains_exact_edge(
        changed.from,
        changed.to,
        &changed.relation,
        changed.status,
        &changed.reason
    )?);
    let db = case
        .edges
        .spill
        .as_mut()
        .ok_or("no spill")?
        .db
        .get_mut()
        .map_err(|_| "locked")?;
    db.pragma_update(None, "max_page_count", pages + 256)?;
    case.add_edge(link(count))?;
    assert_eq!(case.edge_slots(), slots);
    case.validate()?;
    Ok(())
}

#[test]
fn spilled_tail_releases_spare_input_capacity() -> TestResult {
    let mut case = filled()?;
    let mut edge = link(case.edge_count());
    edge.reason.reserve(2 << 20);
    case.add_edge(edge)?;
    let storage = case.edges.spill.as_ref().ok_or("no spill")?;
    let (tail, _) = storage.last.as_ref().ok_or("no tail")?;
    assert!(tail.reason.capacity() <= crate::evidence::MAX_REASON_BYTES);
    Ok(())
}

#[test]
fn grouped_edges_stop_at_the_logical_workspace_ceiling() -> TestResult {
    let maximum = crate::evidence::MAX_PAGED_EDGES;
    let mut case = filled()?;
    assert_eq!(case.relationship_usage(), case.edge_slots());
    assert!(case.edge_slots() < case.edge_count());
    case.enable_paged_relationships();
    assert_eq!(case.relationship_usage(), case.edge_count());
    // Exercise the endpoint directly without making CI write ten million rows
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage.visible = maximum;
    assert_eq!(
        case.add_edge(link(maximum)),
        Err(EvidenceError::QuotaExceeded {
            field: "edges",
            maximum
        })
    );
    Ok(())
}

#[test]
fn mapping_receipts_keep_distinct_targets_across_spill_and_rollback() -> TestResult {
    let mut case = Case::new();
    for kind in ["input", "receipt", "alternative"] {
        case.add_node(kind, None, vec![], json!({}))?;
    }
    let mapping = |n| Edge {
        relation: "mapped_by".into(),
        ..link(n)
    };
    case.add_edge(mapping(0))?;
    assert_eq!(case.mapping_receipts(1)?, [2].into());
    for n in 0..SPILL_AT {
        case.add_edge(link(n))?;
    }
    case.add_edge(mapping(0))?;
    assert_eq!(case.mapping_receipts(1)?, [2].into());
    let failure = case.transaction(|graph| {
        graph.add_edge(mapping(1))?;
        assert_eq!(graph.mapping_receipts(1)?, [2, 3].into());
        Err::<(), _>(EvidenceError::WriteFailed)
    });
    assert_eq!(failure, Err(EvidenceError::WriteFailed));
    assert_eq!(case.mapping_receipts(1)?, [2].into());
    assert_eq!(case.mapping_receipts(2)?.len(), 0);
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage
        .db
        .get_mut()
        .map_err(|_| "locked")?
        .execute("UPDATE links SET digest=zeroblob(32) WHERE position=0", [])?;
    assert!(case.mapping_receipts(1).is_err());
    Ok(())
}

#[test]
fn record_origin_lookups_filter_and_verify_only_visible_parents() -> TestResult {
    let mut case = Case::new();
    for kind in ["record_object", "frame", "frame", "other"] {
        case.add_node(kind, None, vec![], json!({}))?;
    }
    let evidence = |from, to, relation: &str| Edge {
        from,
        to,
        relation: relation.to_owned(),
        ..link(0)
    };
    case.add_edge(evidence(3, 1, "assembled_from"))?;
    case.add_edge(Edge {
        status: EvidenceStatus::Hypothesis,
        ..evidence(2, 1, "candidate_from")
    })?;
    case.add_edge(evidence(3, 1, "candidate_from"))?;
    case.add_edge(evidence(1, 4, "mapped_by"))?;
    case.add_edge(evidence(1, 3, "assembled_from"))?;
    assert_eq!(case.record_origins(1)?, [2, 3].into());
    for n in 0..SPILL_AT {
        case.add_edge(link(n))?;
    }
    assert_eq!(case.record_origins(1)?, [2, 3].into());
    assert_eq!(case.mapping_receipts(1)?, [4].into());
    assert_eq!(case.record_origins(3)?, [1].into());
    assert!(case.record_origins(u64::MAX)?.is_empty());
    let rolled_back = case.transaction(|case| {
        case.add_edge(evidence(4, 1, "assembled_from"))?;
        assert_eq!(case.record_origins(1)?, [2, 3, 4].into());
        Err::<(), _>(EvidenceError::WriteFailed)
    });
    assert!(rolled_back.is_err());
    assert_eq!(case.record_origins(1)?, [2, 3].into());
    case.add_edge(evidence(4, 2, "candidate_from"))?;
    assert_eq!(case.record_origins(2)?, [4].into());

    // Unrelated damage must fail a full integrity check but remain outside
    // the targeted origin lookup
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage
        .db
        .get_mut()
        .map_err(|_| "locked")?
        .execute("UPDATE links SET digest=zeroblob(32) WHERE position=5", [])?;
    assert_eq!(case.record_origins(1)?, [2, 3].into());
    assert!(case.validate().is_err());
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage
        .db
        .get_mut()
        .map_err(|_| "locked")?
        .execute("UPDATE links SET witness_key=-1 WHERE position=4", [])?;
    assert_eq!(
        case.record_origins(1),
        Err(EvidenceError::RelationshipStorage)
    );
    let storage = case.edges.spill.as_mut().ok_or("no spill")?;
    storage.db.get_mut().map_err(|_| "locked")?.execute_batch(
        "UPDATE links SET witness_key=-3 WHERE position=4;
         UPDATE links SET digest=zeroblob(32) WHERE position=0;",
    )?;
    assert_eq!(
        case.record_origins(1),
        Err(EvidenceError::RelationshipStorage)
    );
    Ok(())
}

fn scratch_rows(case: &Case) -> Result<usize, Box<dyn std::error::Error>> {
    let journal = case.edges.spill.as_ref().ok_or("no journal")?;
    Ok(journal.db.lock().map_err(|_| "poisoned")?.query_row(
        "SELECT count(*) FROM links",
        [],
        |row| row.get(0),
    )?)
}

fn sealed(
    case: &Case,
) -> Result<(tempfile::TempDir, std::path::PathBuf), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("case.sqlite");
    let mut graph = crate::evidence::DiskGraph::create(&path)?;
    graph.transaction(|batch| batch.append_case(case))?;
    Ok((directory, path))
}

#[test]
fn workspace_restart_writes_only_the_new_suffix() -> TestResult {
    let mut reference = filled()?;
    let (directory, path) = sealed(&reference)?;
    let graph = crate::evidence::DiskGraph::open(&path)?;
    let budget = crate::job::MemoryBudget::new(8 << 20);
    let mut restored = graph.restore_workspace_case(Some(&budget), directory)?;
    assert_eq!(scratch_rows(&restored)?, 0);
    assert_eq!(restored, reference);
    let count = restored.edge_count();
    let checkpoint = reference.checkpoint_prefix()?;
    let abort = restored.transaction(|case| {
        case.add_edge(link(count))?;
        Err::<(), _>(EvidenceError::WriteFailed)
    });
    assert_eq!(abort, Err(EvidenceError::WriteFailed));
    assert_eq!(restored.edge_count(), count);
    for id in count..count + 19 {
        reference.add_edge(link(id))?;
        restored.add_edge(link(id))?;
        assert_eq!(restored.edge_slots(), reference.edge_slots());
    }
    assert_eq!(scratch_rows(&restored)?, 19);
    assert_eq!(restored, reference);
    assert!(checkpoint.matches(&restored)?);
    assert_eq!(restored.edges()?, reference.edges()?);
    let mut fork = restored.try_clone()?;
    let extra = Edge {
        relation: "new".into(),
        ..link(0)
    };
    fork.add_edge(extra.clone())?;
    assert!(fork.has_edge(1, 2, "new", extra.status)?);
    assert!(!restored.has_edge(1, 2, "new", extra.status)?);
    assert_eq!(scratch_rows(&fork)?, 20);
    drop(restored);
    assert!(path.is_file());
    fork.validate()?;
    drop(fork);
    assert!(!path.exists());
    Ok(())
}

#[test]
fn workspace_origin_queries_cover_both_binding_directions_and_rollback() -> TestResult {
    let mut reference = filled()?;
    let edge = |from, to, relation: &str| Edge {
        from,
        to,
        relation: relation.into(),
        status: EvidenceStatus::Hypothesis,
        reason: "witness".into(),
    };
    // Same target then same source exercises both ways of interning a member list
    for (from, to, relation) in [
        (1, 2, "mapped_by"),
        (3, 2, "mapped_by"),
        (3, 1, "candidate_from"),
        (3, 2, "candidate_from"),
        (2, 1, "assembled_from"),
        (3, 1, "assembled_from"),
    ] {
        reference.add_edge(edge(from, to, relation))?;
    }
    let (directory, path) = sealed(&reference)?;
    let mut case =
        crate::evidence::DiskGraph::open(&path)?.restore_workspace_case(None, directory)?;
    for id in 1..=3 {
        assert_eq!(case.mapping_receipts(id)?, reference.mapping_receipts(id)?);
        assert_eq!(case.record_origins(id)?, reference.record_origins(id)?);
    }
    let status = EvidenceStatus::Hypothesis;
    assert!(case.has_edge(3, 2, "mapped_by", status)?);
    assert!(case.contains_exact_edge(3, 1, "candidate_from", status, "witness")?);
    assert!(!case.contains_exact_edge(3, 1, "candidate_from", status, "wrong")?);
    assert!(!case.has_edge(u64::MAX, 1, "candidate_from", status)?);
    assert!(!case.has_edge(2, 3, "mapped_by", status)?);
    let abort = case.transaction(|case| {
        case.add_edge(edge(1, 3, "mapped_by"))?;
        case.add_edge(edge(2, 2, "assembled_from"))?;
        assert_eq!(case.mapping_receipts(1)?, [2, 3].into());
        assert_eq!(case.record_origins(2)?, [2, 3].into());
        Err::<(), _>(EvidenceError::WriteFailed)
    });
    assert_eq!(abort, Err(EvidenceError::WriteFailed));
    assert_eq!(case.mapping_receipts(1)?, [2].into());
    assert_eq!(case.record_origins(2)?, [3].into());
    assert!(!case.has_edge(1, 3, "mapped_by", status)?);
    assert!(case.has_edge(1, 2, "mapped_by", status)?);
    Ok(())
}

#[test]
fn workspace_restart_rejects_changed_prefix_and_cleans_up() -> TestResult {
    let (directory, path) = sealed(&filled()?)?;
    rusqlite::Connection::open(&path)?.execute("UPDATE bindings SET anchor=2 WHERE base=1", [])?;
    let graph = crate::evidence::DiskGraph::open(&path)?;
    assert!(graph.restore_workspace_case(None, directory).is_err());
    assert!(!path.exists());
    Ok(())
}

#[test]
fn workspace_restart_keeps_small_cases_resident() -> TestResult {
    let mut case = Case::new();
    for kind in ["left", "right"] {
        case.add_node(kind, None, vec![], json!({}))?;
    }
    case.add_edge(link(0))?;
    let (directory, path) = sealed(&case)?;
    let graph = crate::evidence::DiskGraph::open(&path)?;
    let restored = graph.restore_workspace_case(None, directory)?;
    assert_eq!(restored, case);
    assert!(!restored.edges.on_disk());
    assert!(!path.exists());
    Ok(())
}

#[test]
fn workspace_restart_accounts_for_pinned_storage_and_reseals() -> TestResult {
    use crate::{evidence::DiskGraph, job::MemoryBudget};
    let original = filled()?;
    let (insufficient, rejected) = sealed(&original)?;
    let budget = MemoryBudget::new(1 << 20);
    let error = DiskGraph::open(&rejected)?
        .restore_workspace_case(Some(&budget), insufficient)
        .err()
        .ok_or("pinned storage escaped admission")?;
    assert!(matches!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<EvidenceError>()),
        Some(EvidenceError::Memory(_))
    ));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    assert!(!rejected.exists());

    let (directory, path) = sealed(&original)?;
    let budget = MemoryBudget::new(2 << 20);
    let mut resumed = DiskGraph::open(&path)?.restore_workspace_case(Some(&budget), directory)?;
    let before = resumed.charged_memory_bytes().ok_or("missing charge")?;
    assert!(before > 1 << 20);
    let mut next = link(0);
    next.reason = "appended to the resumed case".into();
    resumed.add_edge(next.clone())?;
    assert_eq!(resumed.charged_memory_bytes(), Some(before));
    let (staging, copy) = sealed(&resumed)?;
    let committed = resumed.checkpoint_prefix()?;
    drop(resumed);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    assert!(!path.exists());

    let replay = DiskGraph::open(&copy)?.restore_workspace_case(Some(&budget), staging)?;
    assert!(committed.matches(&replay)?);
    assert_eq!(scratch_rows(&replay)?, 0);
    assert!(replay.contains_exact_edge(1, 2, "contains", next.status, &next.reason)?);
    Ok(())
}

#[test]
fn workspace_restart_requires_read_only_generation() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("writer");
    let graph = crate::evidence::DiskGraph::create(&path)?;
    assert!(graph.restore_workspace_case(None, directory).is_err());
    assert!(!path.exists());
    Ok(())
}

#[test]
fn spilled_bloom_and_inline_fallback_preserve_exact_membership() -> TestResult {
    let mut case = filled()?;
    // Push past BLOOM_ENABLE_VISIBLE and past the 256-entry interned description cap
    for idx in 0..300_usize {
        case.add_edge(Edge {
            from: 1,
            to: 2,
            relation: "contains".into(),
            reason: format!("unique-reason-{idx}"),
            status: EvidenceStatus::Observed,
        })?;
    }
    assert!(case.contains_exact_edge(
        1,
        2,
        "contains",
        EvidenceStatus::Observed,
        "unique-reason-0"
    )?);
    assert!(case.contains_exact_edge(
        1,
        2,
        "contains",
        EvidenceStatus::Observed,
        "unique-reason-299"
    )?);
    assert!(!case.contains_exact_edge(
        1,
        2,
        "contains",
        EvidenceStatus::Observed,
        "never-inserted"
    )?);
    assert!(!case.has_edge(2, 1, "contains", EvidenceStatus::Observed)?);

    // Rolled-back edge must not report as present even though its Bloom bits were set
    let abort = case.transaction(|tx| {
        tx.add_edge(Edge {
            from: 2,
            to: 3,
            relation: "ephemeral".into(),
            reason: "rolled-back-reason".into(),
            status: EvidenceStatus::Hypothesis,
        })?;
        assert!(tx.contains_exact_edge(
            2,
            3,
            "ephemeral",
            EvidenceStatus::Hypothesis,
            "rolled-back-reason"
        )?);
        Err::<(), _>(EvidenceError::WriteFailed)
    });
    assert_eq!(abort, Err(EvidenceError::WriteFailed));
    assert!(!case.has_edge(2, 3, "ephemeral", EvidenceStatus::Hypothesis)?);
    assert!(!case.contains_exact_edge(
        2,
        3,
        "ephemeral",
        EvidenceStatus::Hypothesis,
        "rolled-back-reason"
    )?);

    let cloned = case.try_clone()?;
    assert_eq!(cloned, case);
    cloned.validate()?;
    Ok(())
}
