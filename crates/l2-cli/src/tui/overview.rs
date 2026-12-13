//! Anonymous offline session management and captured-length statistics

use super::{Fleet, Session, packet, rate};
use ratatui::{Frame, layout::Rect, style::Stylize, text::Line, widgets::Paragraph};

#[derive(Default)]
pub(super) struct Lengths {
    pub bytes: u64,
    range: Option<(usize, usize)>,
}

impl Lengths {
    pub(super) fn include(&mut self, size: usize) {
        self.bytes += size as u64;
        let (low, high) = self.range.get_or_insert((size, size));
        *low = (*low).min(size);
        *high = (*high).max(size);
    }
}

pub(super) fn manager(frame: &mut Frame<'_>, area: Rect, fleet: &Fleet) {
    let mut lines = vec![
        Line::from(format!(
            " Sessions {}/{} · masked · Enter inspect",
            fleet.sessions.len(),
            super::SESSION_LIMIT
        ))
        .bold(),
        Line::from("   # State         Frames   Review   Retained").cyan(),
    ];
    let height = usize::from(area.height).saturating_sub(lines.len());
    let start = (fleet.selected + 1).saturating_sub(height);
    for (i, s) in fleet.sessions.iter().enumerate().skip(start).take(height) {
        let line = Line::from(format!(
            "   {} {:<10} {:>9} {:>8} {:>5}/{}",
            i + 1,
            s.status(),
            s.state.frames,
            s.state.issues,
            s.state.packets.len(),
            packet::LIMIT
        ));
        lines.push(if fleet.selected == i {
            line.black().on_cyan()
        } else {
            line
        });
    }
    lines.push(Line::from(" c compare   Space pause   s stop   S stop all"));
    lines.push(Line::from(" o open   x close   r reopen   Tab switch"));
    frame.render_widget(Paragraph::new(lines), area);
}

pub(super) fn comparison(frame: &mut Frame<'_>, area: Rect, fleet: &Fleet, offset: usize) {
    let mut lines = vec![String::new(); 10];
    for (line, name) in lines.iter_mut().zip([
        "Captured",
        "State",
        "Frames",
        "Review",
        "Min B",
        "Mean B",
        "Max B",
        "Read B/s",
        "Bytes",
        "Read fr/s",
    ]) {
        *line = format!(" {name:<11}");
    }
    // The peer is relative to the selection so closing a file never leaves a stale index
    let count = fleet.sessions.len();
    let peer = (fleet.selected + offset.clamp(1, count.saturating_sub(1).max(1))) % count;
    for index in [fleet.selected, peer].into_iter().take(count) {
        if let Some(session) = fleet.sessions.get(index) {
            for (line, value) in lines.iter_mut().zip(column(index, session)) {
                use std::fmt::Write;
                let _ = write!(line, "{value:>17}");
            }
        }
    }
    lines.push(" Tab switch · j/k peer · rates use read time".into());
    frame.render_widget(Paragraph::new(lines.join("\n")), area);
}

fn column(index: usize, session: &Session) -> [String; 10] {
    let s = &session.state;
    let bytes = s.lengths.bytes;
    let (min, max) = s.lengths.range.unwrap_or_default();
    [
        format!("Session {}", index + 1),
        session.status().into(),
        s.frames.to_string(),
        s.issues.to_string(),
        min.to_string(),
        bytes.checked_div(s.frames).unwrap_or_default().to_string(),
        max.to_string(),
        rate(bytes, s.elapsed).to_string(),
        bytes.to_string(),
        rate(s.frames, s.elapsed).to_string(),
    ]
}
