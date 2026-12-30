use super::*;

type TestResult = std::result::Result<(), Box<dyn Error>>;

fn push(queue: &mut FrameQueue, id: u64) -> std::result::Result<(), Box<dyn Error>> {
    queue.push(serde_json::from_str("0")?, 1, id, 8, 1, 2047)?;
    Ok(())
}

#[test]
fn stale_page_cannot_replace_a_newer_turn() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut queue = FrameQueue::default();
    push(&mut queue, 2)?;
    push(&mut queue, 3)?;
    let mut first = queue.first(tmp.path())?.ok_or("empty queue")?;
    let old = first.next;
    first.next = 512;
    first.negatives = first.next - old;
    queue.advance(&first, old, true)?;
    assert!(queue.advance(&first, old, false).is_err());
    let mut restored: FrameQueue = serde_json::from_slice(&serde_json::to_vec(&queue)?)?;
    let next = restored.first(tmp.path())?.ok_or("lost next turn")?;
    assert_eq!(next.receipt, 3);
    restored.advance(&next, next.next, false)?;
    let last = restored.first(tmp.path())?.ok_or("lost cursor")?;
    assert_eq!((last.receipt, last.next, last.negatives), (2, 512, 511));
    restored.advance(&last, last.next, false)?;
    assert!(restored.is_empty());
    Ok(())
}

#[test]
fn disk_full_rolls_back_admission_and_allows_retry() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut queue = FrameQueue::default();
    push(&mut queue, 2)?;
    queue.first(tmp.path())?.ok_or("missing initial range")?;
    let db = &queue.active.as_ref().ok_or("no database")?.db;
    let pages: u32 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    db.pragma_update(None, "max_page_count", pages)?;
    for id in 3..=130 {
        push(&mut queue, id)?;
    }
    let saved = serde_json::to_vec(&queue)?;
    assert!(queue.first(tmp.path()).is_err());
    assert_eq!(queue.pending.len(), 128);
    assert_eq!(serde_json::to_vec(&queue)?, saved);
    let db = &queue.active.as_ref().ok_or("no database")?.db;
    db.pragma_update(None, "max_page_count", 16384)?;
    assert_eq!(
        queue.first(tmp.path())?.ok_or("empty after retry")?.receipt,
        2
    );
    assert!(queue.pending.is_empty());
    assert_eq!(serde_json::to_vec(&queue)?, saved);
    Ok(())
}

#[test]
fn corrupt_rows_cannot_be_read_saved_or_reported_as_finished() -> TestResult {
    for sql in [
        "DELETE FROM ranges",
        "UPDATE ranges SET cursor=cursor+1",
        "UPDATE ranges SET state=CAST(json_set(state, '$.input', 99) AS BLOB)",
    ] {
        let tmp = tempfile::tempdir()?;
        let mut queue = FrameQueue::default();
        push(&mut queue, 2)?;
        queue.first(tmp.path())?.ok_or("missing initial range")?;
        queue
            .active
            .as_ref()
            .ok_or("no database")?
            .db
            .execute(sql, [])?;
        assert!(queue.first(tmp.path()).is_err(), "{sql}");
        assert!(serde_json::to_vec(&queue).is_err(), "{sql}");
        assert!(
            queue
                .report_remaining(&l2_workbench::evidence::Case::new(), true, &mut Vec::new())
                .is_err(),
            "{sql}"
        );
    }
    Ok(())
}

// A short partition must get a turn even as the long partition grows. The saved
// queue holds one cursor per interval regardless of the number of occurrences
#[test]
fn increasing_frame_counts_keep_bounded_checkpoints_and_fair_turns() -> TestResult {
    for scale in [1, 10, 100] {
        let tmp = tempfile::tempdir()?;
        let mut queue = FrameQueue::default();
        let frames = 65_536 * scale;
        queue.push(serde_json::from_str("0")?, 1, 2, 8, 1, frames - 1)?;
        queue.push(serde_json::from_str("1")?, 1, 3, 8, 1, 3)?;
        let mut visited = 1;
        let mut short_done = false;
        let mut turns = 0;
        while let Some(mut page) = queue.first(tmp.path())? {
            turns += 1;
            if page.receipt == 3 {
                assert_eq!(turns, 2);
                queue.advance(&page, page.next, false)?;
                short_done = true;
                continue;
            }
            assert_eq!(page.receipt, 2);
            assert_eq!(page.next, visited);
            let prior = page.next;
            visited = (visited / 512 + 1) * 512;
            page.next = visited;
            page.negatives += visited - prior;
            assert_eq!(page.negatives, visited - 1);
            queue.advance(&page, prior, visited < frames)?;
            if turns == 1 || visited == frames / 2 {
                let checkpoint = serde_json::to_vec(&queue)?;
                assert!(checkpoint.len() < 512);
                queue = serde_json::from_slice(&checkpoint)?;
            }
        }
        assert!(short_done);
        assert_eq!(visited, frames);
        assert_eq!(turns, frames / 512 + 1);
        assert!(queue.is_empty());
        assert_eq!(tmp.path().read_dir()?.count(), 0);
    }
    Ok(())
}
