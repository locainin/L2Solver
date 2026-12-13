//! Compact layout with a scrolling protocol list and persistent selection details

use super::{Dashboard, Fleet, controls::Panel, overview, packet::Page, panels, rate};
use crate::outcome::RunOutcome;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, List, ListItem, ListState, Paragraph},
};

pub(super) fn draw_sessions(frame: &mut Frame<'_>, fleet: &Fleet) {
    if let Some(session) = fleet.sessions.get(fleet.selected) {
        draw(frame, &session.state, Some(fleet));
        panels::overlay(frame, fleet);
    }
}

// Keep session names ordinal and independent of paths, interfaces and packet data
fn strip(frame: &mut Frame<'_>, area: Rect, fleet: &Fleet) {
    let compact = usize::from(area.width) < fleet.sessions.len() * 10;
    let tabs = fleet.sessions.iter().enumerate().map(|(index, session)| {
        let (label, short) = match session.state.outcome() {
            _ if session.state.failure.is_some() => ("Error", "E"),
            RunOutcome::Completed => ("Done", "OK"),
            RunOutcome::Incomplete | RunOutcome::Findings => ("Review", "!"),
            RunOutcome::Interrupted if session.active.is_none() => ("Stop", "S"),
            RunOutcome::Interrupted if session.paused => ("Paused", "P"),
            RunOutcome::Interrupted => ("Read", "…"),
        };
        let tab = format!(" {} {} ", index + 1, if compact { short } else { label });
        if index == fleet.selected {
            tab.black().on_cyan()
        } else {
            tab.gray()
        }
    });
    frame.render_widget(Line::from_iter(tabs), area);
}

pub(super) fn draw(frame: &mut Frame<'_>, state: &Dashboard, fleet: Option<&Fleet>) {
    let session = fleet.and_then(|f| f.sessions.get(f.selected));
    let paused = session.is_some_and(|s| s.paused);
    let stopped = session.is_some_and(|s| s.active.is_none()) && state.source_gap.is_none();
    let multiple = fleet.filter(|f| f.sessions.len() > 1);
    let area = frame.area();
    if area.width < 48 || area.height < 12 {
        frame.render_widget(Paragraph::new("q quit  •  Resize to 48 × 12"), area);
        return;
    }
    let [tabs, head, health, source, list, detail, keys] = Layout::vertical([
        Constraint::Length(u16::from(multiple.is_some() && area.height >= 13)),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(if area.height >= 14 { 6 } else { 5 }),
        Constraint::Length(1),
    ])
    .areas(area);
    if let Some(fleet) = multiple
        && tabs.height > 0
    {
        strip(frame, tabs, fleet);
    }
    heading(frame, head, state, session, multiple, stopped, paused);
    frame.render_widget(
        Line::from(format!(
            " Frames {}   Review {}   Groups {}   {} fr/s",
            state.frames,
            state.issues,
            state.rows.len(),
            rate(state.frames, state.elapsed)
        )),
        health,
    );
    frame.render_widget(
        Line::from(state.failure.map_or_else(
            || {
                if stopped {
                    " Stopped early · Collection unverified".to_owned()
                } else if paused {
                    " Replay paused".to_owned()
                } else {
                    source_note(state)
                }
            },
            |error| format!(" {error} · Collection unverified"),
        ))
        .gray(),
        source,
    );
    controls(frame, keys, multiple.is_some(), session);
    let body = list.union(detail);
    if let (Some(fleet), Some(session)) = (fleet, session) {
        match fleet.ui.panel {
            Panel::Manager => return overview::manager(frame, body, fleet),
            Panel::Compare(offset) => return overview::comparison(frame, body, fleet, offset),
            Panel::Session => {}
        }
        match session.review.page {
            Page::Packets => {
                return panels::packets(
                    frame,
                    body,
                    session,
                    fleet.ui.saved.as_ref(),
                    fleet.ui.prefs.extra_rows,
                );
            }
            Page::Timeline => return panels::timeline(frame, body, state),
            Page::Overview => {}
        }
    }
    protocols(frame, list, state);
    details(frame, detail, state);
}

fn controls(frame: &mut Frame<'_>, area: Rect, multiple: bool, session: Option<&super::Session>) {
    let active = session.filter(|s| s.active.is_some());
    let switch = if multiple { "Tab ←→  " } else { "" };
    let pause = match active {
        Some(s) if s.paused => "Space resume  ",
        Some(s) if !s.state.live => "Space pause  ",
        _ => "",
    };
    let stop = if active.is_some() { "s stop  " } else { "" };
    let nav = if area.width >= 80 && session.is_some_and(|s| !s.state.live) {
        "↑↓  m sessions  c compare"
    } else if area.width >= 68 {
        "↑↓ j/k Home End"
    } else {
        "↑↓"
    };
    frame.render_widget(
        Line::from(format!(" ? help  {switch}{nav}  {pause}{stop}q quit")).cyan(),
        area,
    );
}

fn source_note(state: &Dashboard) -> String {
    #[cfg(feature = "live")]
    if let Some(quality) = state.quality {
        use crate::completion::LiveStopReason;
        let stop = match quality.stop_reason() {
            LiveStopReason::Deadline => "Deadline",
            LiveStopReason::PacketLimit => "Packet limit",
            LiveStopReason::Unavailable => "Unknown stop",
        };
        let note = if quality.capture_dropped() > 0 || quality.interface_dropped() > 0 {
            "Loss reported"
        } else if !quality.loss_counters_authoritative() {
            "Loss counters unverified"
        } else if !quality.supports_complete_collection() {
            "Goal not confirmed"
        } else {
            "No drops reported"
        };
        return format!(" {stop}  ·  {note}");
    }
    let note = match state.source_gap {
        None => "Reading evidence",
        Some(true) => "Source gap reported",
        Some(false) if state.frames == 0 => "No frames",
        Some(false) => "End of capture",
    };
    format!(" {note}  ·  Acquisition unverified")
}

fn details(frame: &mut Frame<'_>, detail: Rect, state: &Dashboard) {
    let details = state.rows.get(state.selected).map_or_else(
        || vec![Line::from("No frame evidence available")],
        |row| {
            let risk = if row.name == "Wi-Fi" && state.wireless_gap {
                "Coverage incomplete"
            } else if row.issues == 0 {
                "No gaps detected"
            } else {
                "Review needed"
            };
            let mut lines = vec![
                Line::from(vec![
                    row.name.bold(),
                    "   ".into(),
                    risk.into(),
                    format!("   {} flagged", row.issues).into(),
                ]),
                Line::from(format!(
                    "First frame #{}   Last #{}   {} fr/s",
                    row.first,
                    row.last,
                    rate(row.frames, state.elapsed)
                )),
                Line::from(format!(
                    "Invalid {}  Truncated {}  Unresolved {}",
                    row.invalid, row.truncated, row.unresolved
                )),
            ];
            if detail.height >= 6
                && let Some(summary) = row.details.summary()
            {
                lines.push(Line::from(summary).cyan());
            }
            lines
        },
    );
    frame.render_widget(
        Paragraph::new(details)
            .block(Block::bordered().title(" Evidence quality  /  Decode risk ")),
        detail,
    );
}

fn protocols(frame: &mut Frame<'_>, area: Rect, state: &Dashboard) {
    let block = Block::bordered().title(" Protocol           Frames      Review    fr/s ");
    if state.rows.is_empty() {
        frame.render_widget(Paragraph::new("  No protocols yet").block(block), area);
        return;
    }
    let items = state.rows.iter().map(|row| {
        let line = format!(
            "{:<12} {:>11} {:>11} {:>7}",
            row.name,
            row.frames,
            row.issues,
            rate(row.frames, state.elapsed)
        );
        let item = ListItem::new(line);
        if row.issues > 0 { item.yellow() } else { item }
    });
    let list = List::new(items)
        .block(block)
        .highlight_symbol("› ")
        .highlight_style(Style::new().black().on_cyan().bold());
    let mut selection = ListState::default().with_selected(Some(state.selected));
    frame.render_stateful_widget(list, area, &mut selection);
}

fn heading(
    frame: &mut Frame<'_>,
    head: Rect,
    state: &Dashboard,
    session: Option<&super::Session>,
    multiple: Option<&Fleet>,
    stopped: bool,
    paused: bool,
) {
    let (status, color) = match state.outcome() {
        _ if state.failure.is_some() => ("Error", Color::Red),
        RunOutcome::Completed => ("Complete", Color::Green),
        RunOutcome::Interrupted if stopped => ("Stopped", Color::Yellow),
        RunOutcome::Interrupted if paused => ("Paused", Color::Yellow),
        RunOutcome::Interrupted => ("Reading", Color::Cyan),
        RunOutcome::Incomplete | RunOutcome::Findings => ("Incomplete", Color::Yellow),
    };
    frame.render_widget(
        Line::from(vec![
            " L2Solver ".black().on_cyan().bold(),
            multiple
                .map_or_else(String::new, |fleet| {
                    format!(" {}/{} ", fleet.selected + 1, fleet.sessions.len())
                })
                .bold(),
            if state.live {
                " LIVE / RECEIVE ONLY "
            } else {
                " PCAP / READ ONLY · masked "
            }
            .bold(),
            Span::styled(status, Style::new().fg(color).bold()),
            format!("  {}", session.map_or("", |s| s.review.label.as_str())).into(),
        ]),
        head,
    );
}
