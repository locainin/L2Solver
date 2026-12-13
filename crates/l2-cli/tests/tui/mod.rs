use super::*;
use crate::capture_fixtures::{LINUX_STP, LLDP, SHORT, WIFI_DRIFT};
use crossterm::event::{KeyEvent, KeyModifiers};
use l2_io::{LinkIo, ReplayLink};
use ratatui::{Terminal, backend::TestBackend};
use std::task::Poll;
use wifi_discovery::SurveyLimits;

fn replay(bytes: &[u8]) -> Result<Dashboard, Box<dyn Error>> {
    let mut source = ReplayLink::new(bytes)?;
    let mut state = Dashboard::default();
    let mut wireless = Survey::new(SurveyLimits::default())?;
    while let Some(frame) = source.recv()? {
        state.observe(&frame, &mut wireless);
    }
    state.finish_wireless(&wireless);
    state.finish(source.collection_summary());
    Ok(state)
}

fn screen(state: &Dashboard, width: u16, height: u16) -> Result<String, Box<dyn Error>> {
    let mut terminal = Terminal::new(TestBackend::new(width, height))?;
    terminal.draw(|frame| view::draw(frame, state, None))?;
    Ok(terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(ratatui::buffer::Cell::symbol)
        .collect())
}

#[test]
fn replay_displays_counts_without_packet_text() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    bytes.extend_from_slice(LLDP.split_at(24).1);
    let state = replay(&bytes)?;
    assert_eq!(state.frames, 2);
    assert_eq!(state.outcome(), RunOutcome::Completed);
    let text = screen(&state, 90, 20)?;
    assert!(text.contains("LLDP") && text.contains("Complete") && text.contains("unverified"));
    assert!(!text.contains("core") && !text.contains(['\x1b', '\x07']));
    assert_eq!(state.rows.first().map(|row| row.frames), Some(2));
    Ok(())
}

#[test]
fn gaps_and_empty_captures_are_incomplete() -> Result<(), Box<dyn Error>> {
    for bytes in [SHORT, WIFI_DRIFT, LLDP.split_at(24).0] {
        let state = replay(bytes)?;
        assert_eq!(state.outcome(), RunOutcome::Incomplete);
        assert!(screen(&state, 64, 16)?.contains("Incomplete"));
    }
    let mut state = replay(LINUX_STP)?;
    state.finish(l2_pcap::CollectionSummary {
        capture_dropped: 1,
        ..Default::default()
    });
    assert_eq!(state.outcome(), RunOutcome::Incomplete);
    Ok(())
}

#[test]
fn selection_stays_in_bounds_and_quit_preserves_completion() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    bytes.extend_from_slice(LINUX_STP.split_at(24).1);
    let mut state = replay(&bytes)?;
    for key in [KeyCode::Up, KeyCode::Down, KeyCode::Down] {
        state.navigate(key);
    }
    assert_eq!(state.selected, 1);
    assert!(screen(&state, 80, 18)?.contains("First frame #2"));
    let mut fleet = Fleet::new(vec![file_session(&bytes)?]);
    fleet.advance(8);
    assert_eq!(
        fleet.key(KeyEvent::from(KeyCode::Char('q'))),
        Some(RunOutcome::Completed)
    );
    Ok(())
}

#[test]
fn cancellation_works_on_tiny_screens() -> Result<(), Box<dyn Error>> {
    let mut state = Dashboard::default();
    for size in [(1, 1), (35, 6), (48, 12), (80, 24)] {
        screen(&state, size.0, size.1)?;
    }
    state.navigate(KeyCode::Down);
    assert_eq!(state.selected, 0);
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    assert_eq!(
        fleet.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        Some(RunOutcome::Interrupted)
    );
    Ok(())
}

#[cfg(feature = "live")]
#[test]
fn live_completion_requires_goal_and_loss_accounting() -> Result<(), Box<dyn Error>> {
    use crate::completion::LiveCaptureQuality;
    use l2_live::StopReason;
    let mut state = replay(LLDP)?;
    for (goal, dropped, expected) in [
        (true, 0, RunOutcome::Incomplete),
        (false, 1, RunOutcome::Incomplete),
        (false, 0, RunOutcome::Completed),
    ] {
        state.finish_live(LiveCaptureQuality::authoritative_for_test(
            Some(StopReason::PacketLimit),
            goal,
            1,
            dropped,
            0,
        ));
        assert_eq!(state.outcome(), expected);
        if dropped > 0 {
            assert!(screen(&state, 80, 18)?.contains("Loss reported"));
        }
    }
    Ok(())
}

#[test]
fn file_source_rejects_stdin_and_surfaces_record_errors() -> Result<(), Box<dyn Error>> {
    assert!(Source::open(&SurveyInput::File("-".into())).is_err());
    let file = tempfile::NamedTempFile::new()?;
    let mut bytes = LLDP.to_vec();
    bytes.extend_from_slice(&[1, 2, 3]);
    std::fs::write(file.path(), bytes)?;
    let mut source = Source::open(&SurveyInput::File(file.path().into()))?;
    let mut state = Dashboard::default();
    assert!(matches!(source.poll(&mut state)?, Poll::Ready(Some(_))));
    assert!(source.poll(&mut state).is_err());
    assert!(state.source_gap.is_none());
    Ok(())
}

#[test]
fn radio_replay_groups_frames_without_displaying_ssids() -> Result<(), Box<dyn Error>> {
    let state = replay(WIFI_DRIFT)?;
    let text = screen(&state, 90, 20)?;
    assert!(text.contains("Wi-Fi"));
    assert!(text.contains("Coverage incomplete"));
    assert!(!text.contains("CorpWiFi"));
    assert_eq!(state.frames, 2);
    assert_eq!(state.rows.len(), 1);
    Ok(())
}

fn selected(fleet: &Fleet) -> Result<&Session, Box<dyn Error>> {
    fleet
        .sessions
        .get(fleet.selected)
        .ok_or_else(|| "missing selection".into())
}

fn file_session(bytes: &[u8]) -> Result<Session, Box<dyn Error>> {
    let file = tempfile::NamedTempFile::new()?;
    std::fs::write(file.path(), bytes)?;
    Session::open(&SurveyInput::File(file.path().into()))
}

#[test]
fn rotation_and_controls_are_independent() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![file_session(LLDP)?, file_session(SHORT)?]);
    fleet.advance(1);
    let [first, second] = fleet.sessions.as_slice() else {
        return Err("missing sessions".into());
    };
    assert_eq!((first.state.frames, second.state.frames), (1, 0));
    fleet.key(KeyEvent::from(KeyCode::Char(' ')));
    fleet.key(KeyEvent::from(KeyCode::Tab));
    fleet.advance(8);
    assert_eq!(fleet.selected, 1);
    assert_eq!(selected(&fleet)?.state.outcome(), RunOutcome::Incomplete);
    assert_eq!(fleet.outcome(), RunOutcome::Interrupted);
    fleet.key(KeyEvent::from(KeyCode::BackTab));
    assert!(selected(&fleet)?.paused);
    fleet.key(KeyEvent::from(KeyCode::Char(' ')));
    fleet.advance(8);
    assert_eq!(selected(&fleet)?.state.outcome(), RunOutcome::Completed);
    assert_eq!(fleet.outcome(), RunOutcome::Incomplete);
    Ok(())
}

#[test]
fn stop_releases_only_selected_source() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![file_session(LLDP)?, file_session(LLDP)?]);
    fleet.key(KeyEvent::from(KeyCode::Char('s')));
    fleet.advance(8);
    assert!(selected(&fleet)?.active.is_none());
    assert_eq!(selected(&fleet)?.state.frames, 0);
    fleet.key(KeyEvent::from(KeyCode::BackTab));
    assert_eq!(selected(&fleet)?.state.outcome(), RunOutcome::Completed);
    assert_eq!(
        fleet.key(KeyEvent::from(KeyCode::Char('q'))),
        Some(RunOutcome::Interrupted)
    );
    Ok(())
}

#[test]
fn truncation_and_decode_errors_count_once() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    // A short Ethernet header with a larger original wire length
    bytes.truncate(44);
    bytes
        .get_mut(32..36)
        .ok_or("missing length")?
        .copy_from_slice(&4_u32.to_le_bytes());
    let state = replay(&bytes)?;
    let row = state.rows.first().ok_or("missing row")?;
    assert_eq!((row.issues, row.truncated, row.invalid), (1, 1, 1));
    assert_eq!(rate(3, Duration::from_millis(500)), 6);
    assert_eq!(rate(3, Duration::ZERO), 0);
    Ok(())
}

#[test]
fn session_strip_is_anonymous_and_tracks_pause() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![file_session(LLDP)?, file_session(WIFI_DRIFT)?]);
    fleet.key(KeyEvent::from(KeyCode::Char(' ')));
    fleet.advance(8);
    let mut terminal = Terminal::new(TestBackend::new(80, 18))?;
    terminal.draw(|frame| view::draw_sessions(frame, &fleet))?;
    let text: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(ratatui::buffer::Cell::symbol)
        .collect();
    assert!(text.contains("1/2") && text.contains("Paused") && text.contains("Tab"));
    assert!(text.contains("2 Review"));
    assert!(!text.contains("CorpWiFi"));
    Ok(())
}

#[test]
fn one_poll_slices_reach_all_eight_sessions() -> Result<(), Box<dyn Error>> {
    let sessions = (0..8)
        .map(|_| file_session(LLDP))
        .collect::<Result<Vec<_>, _>>()?;
    let mut fleet = Fleet::new(sessions);
    for _ in 0..8 {
        assert!(fleet.advance(1));
    }
    assert!(
        fleet
            .sessions
            .iter()
            .all(|s| s.state.frames == 1 && s.active.is_some())
    );
    for _ in 0..8 {
        assert!(fleet.advance(1));
    }
    assert!(!fleet.advance(8));
    assert_eq!(fleet.outcome(), RunOutcome::Completed);
    Ok(())
}

#[test]
fn paused_replay_freezes_rate_and_ignores_repeats() -> Result<(), Box<dyn Error>> {
    use crossterm::event::KeyEventKind;
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    fleet.advance(1);
    let mut space = KeyEvent::from(KeyCode::Char(' '));
    fleet.key(space);
    let elapsed = selected(&fleet)?.state.elapsed;
    for kind in [KeyEventKind::Repeat, KeyEventKind::Release] {
        space.kind = kind;
        fleet.key(space);
        assert!(!fleet.advance(1));
    }
    assert_eq!(selected(&fleet)?.state.elapsed, elapsed);
    assert!(selected(&fleet)?.paused);
    Ok(())
}

#[test]
fn shows_protocol_specific_aggregates() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    bytes.extend_from_slice(LINUX_STP.split_at(24).1);
    let mut state = replay(&bytes)?;
    assert!(screen(&state, 90, 20)?.contains("TTL 120"));
    state.navigate(KeyCode::Down);
    assert!(screen(&state, 90, 20)?.contains("Config 1"));
    Ok(())
}

fn keys(fleet: &mut Fleet, text: &str) {
    for c in text.chars() {
        fleet.key(KeyEvent::from(if c == '\n' {
            KeyCode::Enter
        } else {
            KeyCode::Char(c)
        }));
    }
}

fn render(fleet: &Fleet) -> Result<String, Box<dyn Error>> {
    let mut terminal = Terminal::new(TestBackend::new(90, 24))?;
    terminal.draw(|frame| view::draw_sessions(frame, fleet))?;
    Ok(terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(ratatui::buffer::Cell::symbol)
        .collect())
}

#[test]
fn packet_selection_tracks_tree_notes_and_comparison() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    bytes.extend_from_slice(LINUX_STP.split_at(24).1);
    let mut fleet = Fleet::new(vec![file_session(&bytes)?]);
    fleet.advance(8);
    keys(&mut fleet, "pbnfollow up\nv]");
    let text = render(&fleet)?;
    assert!(text.contains("EtherType") && text.contains("000c") && text.contains("88 cc"));
    assert!(text.contains("follow up") && !text.contains("core") && !text.contains("63 6f 72 65"));
    keys(&mut fleet, "j");
    assert!(render(&fleet)?.contains("Saved #1 LLDP"));
    keys(&mut fleet, "/follow\n");
    let text = render(&fleet)?;
    assert!(text.contains("1/2 matches") && text.contains("follow up"));
    keys(&mut fleet, "/missing\n");
    assert!(render(&fleet)?.contains("0/2 matches"));
    Ok(())
}

#[test]
fn broken_record_does_not_stop_peer() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    bytes.push(1);
    let mut fleet = Fleet::new(vec![file_session(&bytes)?, file_session(LLDP)?]);
    fleet.advance(8);
    assert_eq!(selected(&fleet)?.state.frames, 1);
    assert!(render(&fleet)?.contains("Read error"));
    fleet.key(KeyEvent::from(KeyCode::Tab));
    assert_eq!(selected(&fleet)?.state.outcome(), RunOutcome::Completed);
    assert_eq!(fleet.outcome(), RunOutcome::Incomplete);
    Ok(())
}

#[test]
fn workspace_round_trip_and_private_export() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let workspace = dir.path().join("session.json");
    let export = dir.path().join("stats.json");
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    fleet.advance(8);
    keys(
        &mut fleet,
        &format!(
            "pldesk\nnprivate\nw{}\ne{}\n",
            workspace.display(),
            export.display()
        ),
    );
    let stats = std::fs::read_to_string(&export)?;
    assert!(stats.contains("LLDP") && !stats.contains("private") && !stats.contains("desk"));
    let mut fresh = Fleet::new(vec![file_session(LLDP)?]);
    fresh.advance(8);
    keys(&mut fresh, &format!("u{}\n", workspace.display()));
    let text = render(&fresh)?;
    assert!(text.contains("desk") && text.contains("private"));
    keys(&mut fresh, &format!("w{}\n", export.display()));
    assert_eq!(std::fs::read_to_string(export)?, stats);
    Ok(())
}

#[test]
fn open_close_reopen_and_isolate_bad_path() -> Result<(), Box<dyn Error>> {
    let file = tempfile::NamedTempFile::new()?;
    std::fs::write(file.path(), WIFI_DRIFT)?;
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    keys(&mut fleet, &format!("o{}\n", file.path().display()));
    fleet.advance(12);
    assert_eq!(selected(&fleet)?.state.frames, 2);
    keys(&mut fleet, "x");
    assert_eq!(fleet.sessions.len(), 1);
    keys(&mut fleet, "r");
    fleet.advance(8);
    keys(&mut fleet, "p");
    assert!(render(&fleet)?.contains("Wi-Fi") && !render(&fleet)?.contains("CorpWiFi"));
    keys(&mut fleet, "o-\n");
    assert!(render(&fleet)?.contains("Open error"));
    assert_eq!(fleet.sessions.len(), 3);
    Ok(())
}

#[test]
fn help_timeline_and_filter_navigation() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    fleet.advance(8);
    keys(&mut fleet, "?");
    assert!(render(&fleet)?.contains("Shortcuts"));
    fleet.key(KeyEvent::from(KeyCode::Esc));
    keys(&mut fleet, "t");
    assert!(render(&fleet)?.contains("Frames/s"));
    keys(&mut fleet, "pf");
    assert!(render(&fleet)?.contains("0/1 matches"));
    keys(&mut fleet, "ffbfo");
    for (width, height) in [(1, 1), (48, 12), (80, 24)] {
        Terminal::new(TestBackend::new(width, height))?
            .draw(|frame| view::draw_sessions(frame, &fleet))?;
    }
    Ok(())
}

#[test]
fn offline_limit_does_not_cap_aggregates_or_index_live_frames() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    for _ in 0..packet::LIMIT {
        bytes.extend_from_slice(LLDP.split_at(24).1);
    }
    let state = replay(&bytes)?;
    assert_eq!(state.frames, packet::LIMIT as u64 + 1);
    assert_eq!(state.packets.len(), packet::LIMIT);
    assert_eq!(state.lengths.bytes, state.frames * (LLDP.len() - 40) as u64);
    let mut live = Dashboard {
        live: true,
        ..Dashboard::default()
    };
    let frame = ReplayLink::new(LLDP)?.recv()?.ok_or("missing fixture")?;
    live.observe(&frame, &mut Survey::new(SurveyLimits::default())?);
    assert_eq!(live.frames, 1);
    assert!(live.packets.is_empty());
    Ok(())
}

#[test]
fn timeline_excludes_unobserved_seconds_and_handles_time_jumps() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    fleet.advance(8);
    keys(&mut fleet, "t");
    assert!(render(&fleet)?.contains("0=0  1–9=1"));
    let mut timeline = timeline::Timeline::default();
    for seconds in [1, 100, 99, 99, 70] {
        timeline.include(Some(seconds * 1_000_000_000), 1);
    }
    timeline.include(None, 0);
    assert_eq!(timeline.frames.iter().sum::<u64>(), 3);
    assert_eq!(timeline.review.iter().rev().nth(1), Some(&2));
    assert_eq!(timeline.omitted, 2);
    Ok(())
}

#[test]
fn annotations_survive_accidental_close_and_mismatched_load() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workspace");
    let mut original = Fleet::new(vec![file_session(LLDP)?, file_session(LLDP)?]);
    original.advance(8);
    keys(&mut original, &format!("lother\nw{}\n", path.display()));
    let mut fleet = Fleet::new(vec![file_session(LLDP)?, file_session(SHORT)?]);
    fleet.advance(8);
    keys(&mut fleet, &format!("pnretain\nu{}\n", path.display()));
    let screen = render(&fleet)?;
    assert!(screen.contains("mismatch") && screen.contains("retain") && !screen.contains("other"));
    keys(&mut fleet, "x");
    assert_eq!(fleet.sessions.len(), 2);
    assert!(render(&fleet)?.contains("discard"));
    keys(&mut fleet, "x");
    assert_eq!(fleet.sessions.len(), 1);
    Ok(())
}

#[test]
fn tagged_frames_mask_identifiers_and_track_nested_offsets() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    let len = u32::try_from(bytes.len() - 40 + 4)?;
    bytes
        .get_mut(32..36)
        .ok_or("length")?
        .copy_from_slice(&len.to_le_bytes());
    bytes
        .get_mut(36..40)
        .ok_or("wire length")?
        .copy_from_slice(&len.to_le_bytes());
    bytes.splice(52..52, [0x81, 0x00, 0xab, 0xcd]);
    let mut fleet = Fleet::new(vec![file_session(&bytes)?]);
    fleet.advance(8);
    keys(&mut fleet, "p]");
    let text = render(&fleet)?;
    assert!(text.contains("VLAN") && text.contains("000c") && !text.contains("ab cd"));
    keys(&mut fleet, "]");
    let text = render(&fleet)?;
    assert!(text.contains("0010  88 cc") && !text.contains("core"));
    keys(&mut fleet, "]]]]");
    let text = render(&fleet)?;
    assert!(text.contains("vlan.outer.pcp = 5") && !text.contains(" = 3021"));
    Ok(())
}

#[test]
fn sorting_preserves_record_and_swapped_bindings_navigate() -> Result<(), Box<dyn Error>> {
    let mut bytes = LINUX_STP.to_vec();
    bytes.extend_from_slice(LLDP.split_at(24).1);
    let mut fleet = Fleet::new(vec![file_session(&bytes)?]);
    fleet.advance(8);
    keys(&mut fleet, "phiaa");
    let text = render(&fleet)?;
    assert!(text.contains("Protocol") && text.contains("> #1 "));
    keys(&mut fleet, "j");
    assert!(render(&fleet)?.contains("> #2 "));
    Ok(())
}

#[test]
fn workspace_rejects_control_text_and_changed_capture_time() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("saved");
    let mut original = Fleet::new(vec![file_session(LLDP)?]);
    original.advance(8);
    keys(&mut original, &format!("larchive\nw{}\n", path.display()));
    let mut bytes = LLDP.to_vec();
    *bytes.get_mut(24).ok_or("timestamp")? ^= 1;
    let mut changed = Fleet::new(vec![file_session(&bytes)?]);
    changed.advance(8);
    keys(&mut changed, &format!("u{}\n", path.display()));
    assert!(render(&changed)?.contains("mismatch"));
    let data = std::fs::read_to_string(&path)?;
    std::fs::write(&path, data.replace("archive", "bad\\u001b[2J"))?;
    keys(&mut original, &format!("u{}\n", path.display()));
    let screen = render(&original)?;
    assert!(screen.contains("mismatch") && screen.contains("archive"));
    Ok(())
}

#[test]
fn manager_compares_and_stops_without_discarding() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![file_session(LLDP)?, file_session(WIFI_DRIFT)?]);
    fleet.advance(2);
    keys(&mut fleet, " m");
    let text = render(&fleet)?;
    assert!(text.contains("Sessions 2/8") && text.contains("1/4096"));
    keys(&mut fleet, "jSc");
    assert_eq!(fleet.selected, 1);
    assert!(
        fleet
            .sessions
            .iter()
            .all(|s| s.active.is_none() && !s.paused && s.state.frames == 1)
    );
    let text = render(&fleet)?;
    assert!(text.contains("Session 2") && text.contains("Session 1"));
    assert!(text.contains("Mean B") && text.contains("Read B/s") && text.contains("Stopped"));
    assert!(!text.contains("CorpWiFi"));
    Ok(())
}

#[test]
fn help_search_is_modal_and_split_changes_visible_rows() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    for _ in 0..20 {
        bytes.extend_from_slice(LLDP.split_at(24).1);
    }
    let mut fleet = Fleet::new(vec![file_session(&bytes)?]);
    fleet.advance(32);
    keys(&mut fleet, "p?/MaLfOrMeD\n");
    let text = render(&fleet)?;
    assert!(text.contains("malformed") && !text.contains("bookmark"));
    keys(&mut fleet, "?");
    let before = render(&fleet)?.matches('#').count();
    keys(&mut fleet, "++");
    assert!(render(&fleet)?.matches('#').count() < before);
    keys(&mut fleet, "--");
    assert_eq!(render(&fleet)?.matches('#').count(), before);
    Ok(())
}

#[test]
fn jump_includes_malformed_short_records_and_wraps() -> Result<(), Box<dyn Error>> {
    let mut bytes = LLDP.to_vec();
    let mut record = LLDP.get(24..44).ok_or("record")?.to_vec();
    record
        .get_mut(8..12)
        .ok_or("length")?
        .copy_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(&record);
    bytes.extend_from_slice(&record);
    let mut fleet = Fleet::new(vec![file_session(&bytes)?]);
    fleet.advance(8);
    keys(&mut fleet, "p}");
    assert_eq!(selected(&fleet)?.review.selected, 2);
    keys(&mut fleet, "{");
    assert_eq!(selected(&fleet)?.review.selected, 3);
    keys(&mut fleet, "/LLDP\n}");
    assert!(render(&fleet)?.contains("No visible malformed"));
    Ok(())
}

#[test]
fn html_excludes_annotations_and_preserves_existing_files() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("stats.html");
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    fleet.advance(8);
    keys(
        &mut fleet,
        &format!("plprivate\nn<script>\nE{}\n", path.display()),
    );
    let html = std::fs::read_to_string(&path)?;
    assert!(html.contains("<table") && html.contains("LLDP"));
    assert!(!html.contains("private") && !html.contains("<script>") && !html.contains("core"));
    keys(&mut fleet, &format!("E{}\n", path.display()));
    assert!(render(&fleet)?.contains("File error"));
    Ok(())
}

#[test]
fn theme_selection_survives_workspace_restore() -> Result<(), Box<dyn Error>> {
    use ratatui::style::Color;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("prefs");
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    fleet.advance(8);
    let mut terminal = Terminal::new(TestBackend::new(90, 24))?;
    for (command, background) in [
        ("H".to_owned(), Color::Black),
        ("H".into(), Color::Reset),
        ("H".into(), Color::Cyan),
        ("h".into(), Color::White),
        (
            format!("hw{}\nHu{}\n", path.display(), path.display()),
            Color::Cyan,
        ),
    ] {
        keys(&mut fleet, &command);
        terminal.draw(|frame| view::draw_sessions(frame, &fleet))?;
        assert_eq!(
            terminal
                .backend()
                .buffer()
                .content()
                .first()
                .ok_or("header")?
                .bg,
            background
        );
    }
    Ok(())
}

#[test]
fn comparison_uses_captured_lengths_and_processing_time() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![file_session(LLDP)?]);
    fleet.advance(8);
    let session = fleet.sessions.first_mut().ok_or("session")?;
    session.state.elapsed = Duration::from_secs(1);
    keys(&mut fleet, "c");
    let text = render(&fleet)?;
    for label in ["Min B", "Mean B", "Max B", "Read B/s"] {
        let (_, values) = text.split_once(label).ok_or("metric")?;
        assert_eq!(
            values.split_whitespace().next(),
            Some((LLDP.len() - 40).to_string().as_str())
        );
    }
    Ok(())
}

#[test]
fn comparison_peer_tracks_closed_files() -> Result<(), Box<dyn Error>> {
    let mut fleet = Fleet::new(vec![
        file_session(LLDP)?,
        file_session(SHORT)?,
        file_session(WIFI_DRIFT)?,
    ]);
    fleet.advance(12);
    keys(&mut fleet, "cj");
    assert!(render(&fleet)?.contains("Session 3"));
    keys(&mut fleet, "x");
    let text = render(&fleet)?;
    assert!(
        text.contains("Session 1") && text.contains("Session 2") && !text.contains("Session 3")
    );
    keys(&mut fleet, "x");
    assert_eq!(render(&fleet)?.matches("Session 1").count(), 1);
    Ok(())
}

#[test]
fn old_preferences_keep_contrast_and_default_split() -> Result<(), Box<dyn Error>> {
    let prefs: controls::Preferences =
        serde_json::from_str(r#"{"contrast":true,"inverted_jk":true}"#)?;
    assert!(prefs.contrast && prefs.inverted_jk);
    assert!(matches!(prefs.theme, controls::Theme::Dark));
    assert_eq!(prefs.extra_rows, 0);
    Ok(())
}
