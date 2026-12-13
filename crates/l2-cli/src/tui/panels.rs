//! Packet, timeline and modal views share the acquisition header with the overview

use super::{Dashboard, Fleet, Session, controls::Theme, packet::Packet};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Stylize},
    text::Line,
    widgets::{Block, Clear, Paragraph, Sparkline},
};

const HELP: &str = "g protocols   p packets (files)   t timeline
Files · m sessions   c compare   Enter inspect
j/k choose session or comparison peer
S stop all files and retain results
H dark / light / mono   +/- resize details
E export selected protocol as masked HTML
{ } previous / next visible malformed packet
Tab / Left / Right  switch session
Up / Down or k / j  select row   Home / End
Space pause file   s stop   q quit   Ctrl-C abort
h high contrast   i swap j/k   l edit label
e export protocol selected on g (new JSON)
Packets · first 4096 records per file
PgUp / PgDn jump 10   [ ] select field
** masked   v pin record to compare across tabs
/ search protocol, status, #, note (empty clears)
f all / review / bookmarked   a sort
b bookmark   n edit note (also bookmarks)
o open file   x close   r reopen last / reload
w save workspace   u restore on same files
Use finished files in order · notes saved plain
Enter apply   Ctrl-U clear   Esc cancel
Up / Down scroll help   ? or Esc dismiss";

pub(super) fn help_lines(query: &str) -> impl Iterator<Item = &'static str> {
    let query = query.to_ascii_lowercase();
    HELP.lines()
        .filter(move |line| line.to_ascii_lowercase().contains(&query))
}

pub(super) fn overlay(frame: &mut Frame<'_>, fleet: &Fleet) {
    let area = frame.area();
    if let Some(scroll) = fleet.ui.help {
        frame.render_widget(Clear, area);
        let mut lines = help_lines(&fleet.ui.help_query).collect::<Vec<_>>();
        if lines.is_empty() {
            lines.push("No matches · / search again");
        }
        let count = u16::try_from(lines.len()).unwrap_or(u16::MAX);
        let scroll = scroll.min(count.saturating_sub(area.height.saturating_sub(2)));
        frame.render_widget(
            Paragraph::new(lines.join("\n"))
                .scroll((scroll, 0))
                .block(Block::bordered().title(format!(
                    " Shortcuts · ? close · / search {} ",
                    fleet.ui.help_query
                ))),
            area,
        );
    }
    if area.height > 0 {
        let line = Rect::new(0, area.bottom() - 1, area.width, 1);
        if let Some((kind, text)) = &fleet.ui.prompt {
            frame.render_widget(Clear, line);
            let prefix = format!("{} > ", kind.title());
            let available = usize::from(line.width).saturating_sub(prefix.len() + 1);
            let tail = text
                .chars()
                .skip(text.chars().count().saturating_sub(available))
                .collect::<String>();
            frame.render_widget(Line::from(format!("{prefix}{tail}_")).bold(), line);
        } else if fleet.ui.help.is_none() && !fleet.ui.message.is_empty() {
            frame.render_widget(Clear, line);
            frame.render_widget(Line::from(fleet.ui.message).bold(), line);
        }
    }
    apply_theme(frame, fleet.ui.prefs);
}

fn apply_theme(frame: &mut Frame<'_>, prefs: super::controls::Preferences) {
    let (fg, bg) = match prefs.theme {
        _ if prefs.contrast => (Color::White, Color::Black),
        Theme::Light => (Color::Black, Color::White),
        Theme::Mono => (Color::Reset, Color::Reset),
        Theme::Dark => return,
    };
    // Preserve inverse selection even when the terminal supplies both colors
    for cell in &mut frame.buffer_mut().content {
        if cell.bg == Color::Cyan {
            if fg == bg {
                cell.modifier.insert(ratatui::style::Modifier::REVERSED);
            }
            (cell.fg, cell.bg) = (bg, fg);
        } else {
            (cell.fg, cell.bg) = (fg, bg);
        }
    }
}

pub(super) fn packets(
    frame: &mut Frame<'_>,
    area: Rect,
    session: &Session,
    saved: Option<&Packet>,
    extra: u16,
) {
    let review = &session.review;
    let state = &session.state;
    let rows = review.visible(&state.packets);
    let index = review.position(&rows);
    let [title, list, details] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length((6 + extra).min(area.height.saturating_sub(2))),
    ])
    .areas(area);
    let limit = if state.frames > state.packets.len() as u64 {
        " capped"
    } else {
        ""
    };
    frame.render_widget(
        Line::from(format!(
            " {}/{} matches{limit} · {:?} · {:?} /{}",
            rows.len(),
            state.packets.len(),
            review.filter,
            review.sort,
            review.query
        ))
        .cyan(),
        title,
    );
    let start = (index + 1).saturating_sub(usize::from(list.height));
    let lines = rows
        .iter()
        .enumerate()
        .skip(start)
        .take(usize::from(list.height))
        .map(|(i, p)| {
            let mark = if review.notes.contains_key(&p.number) {
                "*"
            } else {
                " "
            };
            let cursor = if i == index { ">" } else { " " };
            let line = Line::from(format!(
                "{cursor}{mark}#{:<5} {:<12} {:>6} B  {}",
                p.number, p.name, p.size, p.quality
            ));
            if i == index {
                line.black().on_cyan()
            } else {
                line
            }
        })
        .collect::<Vec<_>>();
    frame.render_widget(Paragraph::new(lines), list);
    let Some(p) = rows.get(index) else { return };
    packet_details(frame, details, p, review, saved);
}

fn packet_details(
    frame: &mut Frame<'_>,
    details: Rect,
    p: &Packet,
    review: &super::packet::Review,
    saved: Option<&Packet>,
) {
    let nodes = p.tree();
    let current = review.node.min(nodes.len() - 1);
    // Reserve three lines for hex, bookmark and comparison even at minimum height
    let visible = usize::from(details.height.saturating_sub(3));
    let start = (current + 1).saturating_sub(visible);
    let mut lines = Vec::new();
    for (i, (offset, text)) in nodes.iter().enumerate().skip(start).take(visible) {
        let cursor = if i == current { ">" } else { " " };
        let at = offset.map_or_else(|| "    ".into(), |n| format!("{n:04x}"));
        lines.push(Line::from(format!("{cursor} {at} {text}")));
    }
    if let Some((Some(offset), _)) = nodes.get(current) {
        lines.push(Line::from(p.hex(*offset)).cyan());
    }
    if let Some(note) = review.notes.get(&p.number) {
        lines.push(Line::from(format!(" * {note}")));
    }
    if let Some(other) = saved {
        lines.push(Line::from(format!(
            " Saved #{} {} {} B {} · Δ {:+} B",
            other.number,
            other.name,
            other.size,
            other.quality,
            i128::try_from(p.size).unwrap_or_default()
                - i128::try_from(other.size).unwrap_or_default()
        )));
    }
    frame.render_widget(Paragraph::new(lines), details);
}

pub(super) fn timeline(frame: &mut Frame<'_>, area: Rect, state: &Dashboard) {
    let t = &state.timeline;
    let [title, frames, issues, distribution] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Ratio(1, 3),
        Constraint::Ratio(1, 3),
        Constraint::Min(3),
    ])
    .areas(area);
    frame.render_widget(
        Line::from(format!(
            " Latest 30 capture seconds · missing/late {}",
            t.omitted
        )),
        title,
    );
    for (region, bins, label) in [
        (frames, &t.frames, "Frames/s"),
        (issues, &t.review, "Flagged/s"),
    ] {
        let peak = bins.iter().max().copied().unwrap_or_default();
        let mut plot = region;
        plot.x += 16;
        plot.width = 30;
        frame.render_widget(Line::from(format!("{label} {peak}↑")), region);
        frame.render_widget(Sparkline::default().data(bins).cyan(), plot);
    }
    let mut counts = [0_u64; 4];
    for bin in t.frames.into_iter().rev().take(t.span) {
        let slot = match bin {
            0 => 0,
            1..=9 => 1,
            10..=99 => 2,
            _ => 3,
        };
        if let Some(value) = counts.get_mut(slot) {
            *value += 1;
        }
    }
    let [zero, low, mid, high] = counts;
    let invalid: u64 = state.rows.iter().map(|r| r.invalid).sum();
    let truncated: u64 = state.rows.iter().map(|r| r.truncated).sum();
    let unresolved: u64 = state.rows.iter().map(|r| r.unresolved).sum();
    frame.render_widget(Paragraph::new(format!(" Seconds: 0={zero}  1–9={low}  10–99={mid}  100+={high}\n All: OK {}  Flagged {}\n Invalid {invalid}  Short {truncated}  Unknown {unresolved}",state.frames-state.issues,state.issues)),distribution);
}
