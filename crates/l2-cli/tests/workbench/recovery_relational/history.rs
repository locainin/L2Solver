use super::super::{RelationalCohortKey, RelationalDiscoveryContext, RelationalLane, StoredSample};
use super::RelationalReplayHistories;
use l2_workbench::job::{MemoryBudget, MemoryClass};
use l2_workbench::protocol::{
    Direction, MessageContext, RelationalOperationTemplate, RelationalReplayHistory,
};

#[test]
fn cohort_history_budget() -> Result<(), Box<dyn std::error::Error>> {
    let mut histories = RelationalReplayHistories::default();
    let maximum_bytes = 16 * 1024;
    let first = context("first", 1);
    let second = context("second", 2);
    let mut rule = super::super::search_budget_tests::expected_session_relative_rule();

    let first_history = histories
        .for_context(&first, 128, maximum_bytes)
        .ok_or("one small cohort should use available shared history memory")?;
    for counter in 0..20 {
        let RelationalOperationTemplate::Sha256CounterXor(ref mut operation) = rule.operation;
        operation.initial_counter = counter;
        assert!(first_history.register_published_rule(&rule));
    }
    assert!(first_history.storage_bytes() > maximum_bytes / 128);

    let second_history = histories
        .for_context(&second, 128, maximum_bytes)
        .ok_or("another small cohort should use the remaining shared memory")?;
    for counter in 20..30 {
        let RelationalOperationTemplate::Sha256CounterXor(ref mut operation) = rule.operation;
        operation.initial_counter = counter;
        assert!(second_history.register_published_rule(&rule));
    }
    assert!(
        histories
            .retained_bytes()
            .is_some_and(|bytes| bytes <= maximum_bytes)
    );
    let mut first_incremental = first;
    first_incremental.lane = RelationalLane::Incremental;
    assert!(
        histories
            .for_context(&first_incremental, 128, maximum_bytes)
            .is_some()
    );
    Ok(())
}

#[test]
fn histories_share_charge() -> Result<(), Box<dyn std::error::Error>> {
    let maximum_bytes = 16 * 1024;
    let memory = MemoryBudget::new(u64::try_from(maximum_bytes * 2)?);
    let mut histories = RelationalReplayHistories::default();

    assert!(histories.admit_capacity(&memory, maximum_bytes)?);
    for (source, node_id) in [("first", 1), ("second", 2)] {
        let context = context(source, node_id);
        let history = histories
            .take_for_context(&context, 128, maximum_bytes)
            .ok_or("missing history")?;
        histories.return_context(&context, history)?;
    }

    assert_eq!(
        memory.snapshot()?.used_bytes,
        u64::try_from(maximum_bytes * 2)?
    );
    drop(histories);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn restored_total_limit() -> Result<(), Box<dyn std::error::Error>> {
    let histories = oversized_histories()?;

    assert!(!histories.retained_within(1024));
    Ok(())
}

#[test]
fn rejected_total_keeps_charge() -> Result<(), Box<dyn std::error::Error>> {
    let memory = MemoryBudget::new(2048);
    let lease = memory.try_reserve(MemoryClass::Executor, 2048)?;
    let mut histories = oversized_histories()?;

    assert!(!histories.retain_memory(Some(lease), 1024));
    assert_eq!(memory.snapshot()?.used_bytes, 2048);
    drop(histories);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

fn oversized_histories() -> Result<RelationalReplayHistories, serde_json::Error> {
    serde_json::from_value(serde_json::json!({
        "slots": [{
            "key": {
                "source_id": "x".repeat(2048),
                "scope_json": "scope",
                "endpoints_json": "{}",
                "direction": "first_to_second",
                "framing_rule_json": "framed",
                "schema_json": "{}"
            },
            "signature": [],
            "history": RelationalReplayHistory::new(0)
        }]
    }))
}

#[test]
fn restored_lane_capacity() -> Result<(), Box<dyn std::error::Error>> {
    let maximum_bytes = 16 * 1024;
    let normal = context("resume", 1);
    let mut histories = RelationalReplayHistories::default();
    let history = histories
        .for_context(&normal, 128, maximum_bytes)
        .ok_or("missing normal history")?;
    assert!(history.register_published_rule(
        &super::super::search_budget_tests::expected_session_relative_rule()
    ));
    // Restored strings need not keep the original allocator capacity
    histories
        .slots
        .first_mut()
        .ok_or("missing history slot")?
        .key
        .source_id
        .reserve(512);

    for lane in [RelationalLane::Normal, RelationalLane::Incremental] {
        let mut context = normal.clone();
        context.lane = lane;
        let expected = serde_json::to_value(histories.published_history(&context, maximum_bytes))?;
        let bytes = serde_json::to_vec(&histories)?;
        let mut restored: RelationalReplayHistories = serde_json::from_slice(&bytes)?;
        let retained = restored.retained_bytes();
        let saved_limit = restored
            .slots
            .first()
            .map(|slot| slot.history.maximum_bytes());
        let resumed = restored
            .resume_context(&context, maximum_bytes)
            .ok_or_else(|| {
                format!(
                    "saved cohort history was not restored: retained={retained:?}, \
                     saved_limit={saved_limit:?}, shared_limit={maximum_bytes}"
                )
            })?;
        assert_eq!(serde_json::to_value(resumed)?, expected);
        assert!(restored.resume_context(&context, 1).is_none());

        context
            .samples
            .first_mut()
            .ok_or("missing cohort sample")?
            .session_order += 1;
        assert!(restored.resume_context(&context, maximum_bytes).is_none());
    }
    Ok(())
}

#[test]
fn legacy_slot_ceiling() -> Result<(), Box<dyn std::error::Error>> {
    #[expect(
        dead_code,
        reason = "model the persisted layout before runtime lease ownership"
    )]
    struct LegacySlot {
        key: RelationalCohortKey,
        signature: Box<[super::super::HistorySampleIdentity]>,
        history: RelationalReplayHistory,
    }

    let maximum_bytes = 16 * 1024;
    let context = context("legacy", 1);
    let mut histories = RelationalReplayHistories::default();
    let history = histories
        .for_context(&context, 128, maximum_bytes)
        .ok_or("missing legacy history")?;
    assert_eq!(history.storage_bytes(), 0);
    let current = histories.retained_bytes().ok_or("history size overflow")?;
    let runtime_overhead = std::mem::size_of::<super::HistorySlot>()
        .checked_sub(std::mem::size_of::<LegacySlot>())
        .ok_or("legacy slot grew")?;
    let legacy_retained = current
        .checked_sub(runtime_overhead * 2)
        .ok_or("legacy history size underflow")?;
    let legacy_ceiling = maximum_bytes
        .checked_sub(legacy_retained)
        .and_then(|bytes| bytes.checked_div(5))
        .and_then(|bytes| bytes.checked_mul(4))
        .ok_or("legacy history ceiling overflow")?;
    let mut saved = serde_json::to_value(&histories)?;
    *saved
        .pointer_mut("/slots/0/history/max_bytes")
        .ok_or("missing history ceiling")? = serde_json::json!(legacy_ceiling);
    let mut restored: RelationalReplayHistories = serde_json::from_value(saved)?;

    assert!(restored.resume_context(&context, maximum_bytes).is_some());

    let mut detached = RelationalReplayHistories::default();
    let active = detached
        .take_for_context(&context, 128, maximum_bytes)
        .ok_or("missing detached legacy history")?;
    let mut saved_active = serde_json::to_value(active)?;
    *saved_active
        .get_mut("max_bytes")
        .ok_or("missing active history ceiling")? = serde_json::json!(legacy_ceiling);
    let saved_slots = serde_json::to_vec(&detached)?;
    let restored_active = serde_json::from_value(saved_active)?;
    let restored_slots: RelationalReplayHistories = serde_json::from_slice(&saved_slots)?;
    assert!(
        restored_slots
            .take_restored_context(&context, maximum_bytes, restored_active)
            .is_ok()
    );
    Ok(())
}

#[test]
fn detached_history_identity() -> Result<(), Box<dyn std::error::Error>> {
    let maximum_bytes = 16 * 1024;
    let context = context("detached", 1);
    let mut histories = RelationalReplayHistories::default();
    let mut active = histories
        .take_for_context(&context, 128, maximum_bytes)
        .ok_or("missing active history")?;
    assert!(active.register_published_rule(
        &super::super::search_budget_tests::expected_session_relative_rule()
    ));
    let expected = serde_json::to_value(&active)?;
    let ceiling = active.maximum_bytes();
    let saved_slots = serde_json::to_vec(&histories)?;
    let saved_history = serde_json::to_vec(&active)?;
    let mut restored: RelationalReplayHistories = serde_json::from_slice(&saved_slots)?;
    let saved = serde_json::from_slice(&saved_history)?;
    let active = restored.take_restored_context(&context, maximum_bytes, saved)?;
    assert_eq!(active.maximum_bytes(), ceiling);
    assert_eq!(serde_json::to_value(&active)?, expected);
    restored.return_context(&context, active)?;
    let returned = restored
        .resume_context(&context, maximum_bytes)
        .ok_or("history was not returned")?;
    assert_eq!(serde_json::to_value(returned)?, expected);

    let mut changed = context.clone();
    changed
        .samples
        .first_mut()
        .ok_or("missing history sample")?
        .session_order += 1;
    let restored: RelationalReplayHistories = serde_json::from_slice(&saved_slots)?;
    let saved = serde_json::from_slice(&saved_history)?;
    assert!(
        restored
            .take_restored_context(&changed, maximum_bytes, saved)
            .is_err()
    );
    let restored: RelationalReplayHistories = serde_json::from_slice(&saved_slots)?;
    let saved = serde_json::from_slice(&saved_history)?;
    assert!(restored.take_restored_context(&context, 1, saved).is_err());
    Ok(())
}

#[test]
fn rejected_restore_is_atomic() -> Result<(), Box<dyn std::error::Error>> {
    let maximum_bytes = 16 * 1024;
    let context = context("rejected", 1);
    let mut histories = RelationalReplayHistories::default();
    let active = histories
        .take_for_context(&context, 128, maximum_bytes)
        .ok_or("missing active history")?;
    drop(active);

    let mut rejected = RelationalReplayHistory::new(maximum_bytes);
    assert!(rejected.register_published_rule(
        &super::super::search_budget_tests::expected_session_relative_rule()
    ));
    assert!(rejected.storage_bytes() > 0);
    assert!(
        histories
            .take_restored_context(&context, maximum_bytes, rejected)
            .is_err()
    );
    let slot = histories.slots.first().ok_or("missing history slot")?;
    assert_eq!(slot.history.maximum_bytes(), 0);
    assert_eq!(slot.history.storage_bytes(), 0);
    Ok(())
}

#[test]
fn shared_charge_lifetime() -> Result<(), Box<dyn std::error::Error>> {
    let maximum_bytes = 16 * 1024;
    let context = context("discarded", 1);
    let mut histories = RelationalReplayHistories::default();
    drop(
        histories
            .take_for_context(&context, 128, maximum_bytes)
            .ok_or("missing active history")?,
    );

    let memory = MemoryBudget::new(64 * 1024);
    assert!(histories.admit_capacity(&memory, maximum_bytes)?);
    let shared = u64::try_from(maximum_bytes * 2)?;
    let restored = RelationalReplayHistory::new(1024);
    let active = histories.take_restored_context(&context, maximum_bytes, restored)?;
    histories.return_context(&context, active)?;
    assert_eq!(memory.snapshot()?.used_bytes, shared);
    let encoded = serde_json::to_vec(&histories)?;
    let decoded: RelationalReplayHistories = serde_json::from_slice(&encoded)?;
    assert_eq!(serde_json::to_vec(&decoded)?, encoded);

    let raised = histories
        .published_history(&context, maximum_bytes)
        .ok_or("history ceiling was not raised")?
        .maximum_bytes();
    assert!(raised > 1024);
    assert_eq!(memory.snapshot()?.used_bytes, shared);
    histories.discard_context(&context);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    drop(histories);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

fn context(source: &str, node_id: u64) -> RelationalDiscoveryContext {
    let key = RelationalCohortKey {
        source_id: source.to_owned(),
        scope_json: "scope".to_owned(),
        endpoints_json: "{}".to_owned(),
        direction: Direction::FirstToSecond,
        framing_rule_json: "framed".to_owned(),
        schema_json: "{}".to_owned(),
    };
    RelationalDiscoveryContext {
        lane: RelationalLane::Normal,
        key,
        sample_node_ids: vec![node_id],
        samples: vec![StoredSample {
            node_id,
            context: MessageContext {
                source: source.to_owned(),
                scope: "scope".to_owned(),
                session: node_id,
                direction: Direction::FirstToSecond,
            },
            session_order: node_id,
            direction_node_id: node_id,
            episode_node_id: node_id,
            stream_offset: 0,
        }],
        sessions_available: 1,
        omitted_sessions: 0,
        omitted_samples: 0,
        source_eligibility_omissions: 0,
        input_coverage_complete: true,
    }
}
