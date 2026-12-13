use super::support::event;
use l2_workbench::{
    evidence::Case,
    journal::{Chain, ChainDeadline, ChainPlan, EventJoin, EventSelector, Journal, JournalOptions},
};
use serde_json::json;
use std::error::Error;
use std::time::Duration;

#[path = "chains/deadline.rs"]
mod deadline;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn new_journal() -> TestResult<(tempfile::TempDir, Journal)> {
    let dir = tempfile::tempdir()?;
    let journal = Journal::create(dir.path(), &Case::new(), JournalOptions::default())?;
    Ok((dir, journal))
}

fn kind_sel(kind: &str) -> EventSelector {
    EventSelector {
        kind: Some(kind.into()),
        ..Default::default()
    }
}

const fn plan(steps: Vec<EventSelector>, same_actor: bool) -> ChainPlan {
    ChainPlan {
        steps,
        same_actor,
        max_gap_ticks: None,
        limit: None,
        joins: Vec::new(),
        max_elapsed_ms: ChainDeadline::unlimited(),
    }
}

fn collect_chains(journal: &Journal, chain_plan: &ChainPlan) -> TestResult<(u64, Vec<Chain>)> {
    let mut out = Vec::new();
    let count = journal.visit_chains(chain_plan, |c| {
        out.push(c);
        Ok(())
    })?;
    Ok((count, out))
}

#[test]
fn chains_isolate_scopes_actors_sources_clocks_and_large_u64_fields() -> TestResult {
    // 1. Scope, actor, and source isolation
    let (_d1, mut j1) = new_journal()?;
    for e in [
        event(1, "lookup", "lan", "host-A"),
        event(10_000, "connect", "other-lan", "host-A"),
        event(20_000, "connect", "lan", "host-B"),
        event(30_000, "connect", "lan", "host-A"),
    ] {
        j1.record_event(&e)?;
    }
    let mut other_src = event(25_000, "connect", "lan", "host-A");
    other_src.source = "source-B".into();
    j1.record_event(&other_src)?;
    let (_, chains) = collect_chains(
        &j1,
        &plan(vec![kind_sel("lookup"), kind_sel("connect")], true),
    )?;
    assert_eq!(chains.len(), 1);
    let c = chains.first().ok_or("missing chain")?;
    assert_eq!(c.events.get(1).ok_or("missing 2nd")?.packet, 30_000);
    assert_eq!(c.relation, "capture_order_cooccurrence");

    // 2. Non-comparable clocks do not match bounded time gaps
    let (_d2, mut j2) = new_journal()?;
    j2.record_event(&event(1, "start", "lan", "host"))?;
    let mut other_clk = event(2, "finish", "lan", "host");
    other_clk.clock = Some("different-clock".into());
    j2.record_event(&other_clk)?;
    let mut fin_sel = kind_sel("finish");
    fin_sel.fields.insert("result".into(), json!("observed"));
    let mut gap_plan = plan(vec![kind_sel("start"), fin_sel], true);
    gap_plan.max_gap_ticks = Some(100);
    assert_eq!(collect_chains(&j2, &gap_plan)?.0, 0);

    // 3. Large unsigned integers do not collapse in selectors or joins
    let (_d3, mut j3) = new_journal()?;
    let mut obs = event(1, "observation", "lan", "host");
    obs.fields = json!({"token": u64::MAX});
    j3.record_event(&obs)?;
    let mut tok_sel = kind_sel("observation");
    tok_sel.fields.insert("token".into(), json!(u64::MAX - 1));
    assert_eq!(collect_chains(&j3, &plan(vec![tok_sel], true))?.0, 0);

    let (_d4, mut j4) = new_journal()?;
    for (pkt, kind, token) in [
        (1, "request", u64::MAX - 1),
        (2, "response", u64::MAX),
        (3, "response", u64::MAX - 1),
    ] {
        let mut e = event(pkt, kind, "lan", "host");
        e.fields = json!({"token": token});
        j4.record_event(&e)?;
    }
    let mut join_plan = plan(vec![kind_sel("request"), kind_sel("response")], true);
    join_plan.joins.push(EventJoin {
        left_step: 0,
        left_field: "fields.token".into(),
        right_step: 1,
        right_field: "fields.token".into(),
    });
    let (_, joined) = collect_chains(&j4, &join_plan)?;
    let pkts: Vec<_> = joined
        .iter()
        .filter_map(|ch| ch.events.get(1).map(|e| e.packet))
        .collect();
    assert_eq!(pkts, [3]);
    Ok(())
}

#[test]
fn chain_counts_limits_and_peer_actor_joins() -> TestResult {
    // 1. Returned count matches visitor calls and obeys limit
    let (_d1, mut j1) = new_journal()?;
    for pkt in 1..=3 {
        j1.record_event(&event(pkt, "observation", "lan", "host"))?;
    }
    let mut all_plan = plan(vec![EventSelector::default()], false);
    let (all_count, all_chains) = collect_chains(&j1, &all_plan)?;
    assert_eq!((all_count, all_chains.len()), (3, 3));

    all_plan.limit = Some(2);
    let (lim_count, lim_chains) = collect_chains(&j1, &all_plan)?;
    assert_eq!(lim_count, 2);
    let pkts: Vec<_> = lim_chains
        .iter()
        .filter_map(|c| c.events.first().map(|e| e.packet))
        .collect();
    assert_eq!(pkts, [1, 2]);

    // 2. Peer-to-actor join excludes unrelated actors
    let (_d2, mut j2) = new_journal()?;
    for (pkt, kind, actor, peer) in [
        (1, "request", "client", "server"),
        (2, "response", "server", "client"),
        (3, "response", "other-server", "client"),
    ] {
        let mut e = event(pkt, kind, "lan", actor);
        e.peer = Some(peer.into());
        j2.record_event(&e)?;
    }
    let mut join_plan = plan(vec![kind_sel("request"), kind_sel("response")], false);
    join_plan.joins.push(EventJoin {
        left_step: 0,
        left_field: "peer".into(),
        right_step: 1,
        right_field: "actor".into(),
    });
    let (_, found) = collect_chains(&j2, &join_plan)?;
    assert_eq!(found.len(), 1);
    assert_eq!(
        found
            .first()
            .and_then(|c| c.events.get(1))
            .and_then(|e| e.actor.as_deref()),
        Some("server")
    );
    Ok(())
}

#[test]
fn chain_deadlines_enforce_zero_visitor_sqlite_and_nested_guards() -> TestResult {
    // 1. Expired deadline emits nothing and clears for subsequent unlimited query
    let (_d1, mut j1) = new_journal()?;
    j1.record_event(&event(1, "start", "lan", "host"))?;
    let mut p = plan(vec![EventSelector::default()], true);
    p.max_elapsed_ms = ChainDeadline::limited(0);
    let mut emitted = 0;
    assert!(
        j1.visit_chains(&p, |_| {
            emitted += 1;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(emitted, 0);
    p.max_elapsed_ms = ChainDeadline::unlimited();
    assert_eq!(collect_chains(&j1, &p)?.0, 1);

    // 2. Blocking visitor fails on expiry, preserves visitor error, clears handler
    let (_d2, mut j2) = new_journal()?;
    for pkt in 1..=256 {
        j2.record_event(&event(pkt, "start", "lan", "host"))?;
    }
    let mut vp = plan(vec![EventSelector::default()], true);
    vp.limit = Some(1);
    vp.max_elapsed_ms = ChainDeadline::limited(100);
    let mut called = false;
    assert!(
        j2.visit_chains(&vp, |_| {
            called = true;
            std::thread::sleep(Duration::from_millis(150));
            Ok(())
        })
        .is_err()
    );
    assert!(called);
    let Err(vis_err) = j2.visit_chains(&vp, |_| {
        std::thread::sleep(Duration::from_millis(150));
        Err(std::io::Error::other("visitor rejected the chain").into())
    }) else {
        return Err("visitor error must be returned".into());
    };
    assert!(vis_err.to_string().contains("visitor rejected the chain"));
    vp.max_elapsed_ms = ChainDeadline::unlimited();
    vp.limit = None;
    assert_eq!(collect_chains(&j2, &vp)?.0, 256);

    // 3. Nested query rejected without breaking outer query
    let inner = plan(vec![EventSelector::default()], false);
    let mut outer = inner.clone();
    outer.limit = Some(1);
    outer.max_elapsed_ms = ChainDeadline::limited(1_000);
    let mut nested_err = None;
    let out_count = j1.visit_chains(&outer, |_| {
        let Err(e) = j1.visit_chains(&inner, |_| Ok(())) else {
            return Err(std::io::Error::other("nested query must fail").into());
        };
        nested_err = Some(e.to_string());
        Ok(())
    })?;
    assert_eq!(out_count, 1);
    assert!(
        nested_err
            .as_deref()
            .is_some_and(|m| m.contains("nested chain queries are not supported"))
    );
    Ok(())
}

#[test]
fn sqlite_deadline_chain_budget_error() -> TestResult {
    let (_dir, mut journal) = new_journal()?;
    for packet in 1..=128 {
        journal.record_event(&event(packet, "observation", "lan", "host"))?;
    }
    let mut p = plan(vec![EventSelector::default(); 4], false);
    p.max_elapsed_ms = ChainDeadline::limited(20);
    let err = journal
        .visit_chains(&p, |_| Ok(()))
        .err()
        .ok_or("join must exhaust deadline")?;
    assert!(
        err.to_string()
            .contains("chain query time budget is exhausted")
    );
    Ok(())
}

#[test]
fn journal_and_chain_integrity_checks_detect_tampered_rows_before_filtering() -> TestResult {
    // 1. Disagreed actor fails verify()
    let (d1, mut j1) = new_journal()?;
    j1.record_event(&event(1, "start", "lan", "host"))?;
    j1.verify()?;
    rusqlite::Connection::open(d1.path().join("journal.sqlite"))?
        .execute("UPDATE events SET actor='different-host'", [])?;
    assert!(j1.verify().is_err());

    // 2. Tampered kind hidden by filter still fails before visitor
    let (d2, mut j2) = new_journal()?;
    j2.record_event(&event(1, "start", "lan", "host"))?;
    rusqlite::Connection::open(d2.path().join("journal.sqlite"))?
        .execute("UPDATE events SET kind='hidden-by-filter'", [])?;
    let mut called = false;
    let err2 = j2
        .visit_chains(&plan(vec![kind_sel("start")], true), |_| {
            called = true;
            Ok(())
        })
        .err()
        .ok_or("must fail")?;
    assert!(!called && err2.to_string().contains("index columns disagree"));

    // 3. Altered unindexed value fails event identity check
    let (d3, mut j3) = new_journal()?;
    let mut first = event(1, "start", "lan", "host");
    first.fields = json!({"result": "observed"});
    let mut second = event(2, "start", "lan", "host");
    second.fields = json!({"result": "observed"});
    j3.record_event(&first)?;
    j3.record_event(&second)?;
    second.fields = json!({"result": "hidden-by-filter"});
    rusqlite::Connection::open(d3.path().join("journal.sqlite"))?.execute(
        "UPDATE events SET value=?1 WHERE packet=2",
        [serde_json::to_string(&second)?],
    )?;
    let mut sel = kind_sel("start");
    sel.fields.insert("result".into(), json!("observed"));
    let mut p3 = plan(vec![sel], true);
    p3.limit = Some(1);
    let err3 = j3
        .visit_chains(&p3, |_| {
            called = true;
            Ok(())
        })
        .err()
        .ok_or("must fail")?;
    assert!(!called && err3.to_string().contains("event identity mismatch"));

    // 4. Negative row id outside public cursor fails both visit_chains and verify
    let (d4, mut j4) = new_journal()?;
    j4.record_event(&event(1, "altered", "lan", "host"))?;
    j4.record_event(&event(2, "selected", "lan", "host"))?;
    rusqlite::Connection::open(d4.path().join("journal.sqlite"))?
        .execute("UPDATE events SET id=-1 WHERE packet=1", [])?;
    let err4 = j4
        .visit_chains(&plan(vec![kind_sel("selected")], true), |_| {
            called = true;
            Ok(())
        })
        .err()
        .ok_or("must fail")?;
    assert!(
        !called && err4.to_string().contains("row ID must be positive") && j4.verify().is_err()
    );
    Ok(())
}
