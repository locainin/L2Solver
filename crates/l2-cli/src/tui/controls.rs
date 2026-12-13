//! Modal input routing keeps typed notes, searches and paths out of command handling

use super::{
    Fleet, RunOutcome, Session,
    packet::{Filter, Packet, Page, Sort},
    workspace,
};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use l2_cli::arguments::SurveyInput;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Default, Serialize, Deserialize, Clone, Copy)]
pub(super) struct Preferences {
    #[serde(default)]
    pub theme: Theme,
    #[serde(default)]
    pub extra_rows: u16,
    pub contrast: bool,
    pub inverted_jk: bool,
}

pub(super) const MAX_EXTRA_ROWS: u16 = 12;

#[derive(Default, Serialize, Deserialize, Clone, Copy)]
pub(super) enum Theme {
    #[default]
    Dark,
    Light,
    Mono,
}

#[derive(Default, Clone, Copy)]
pub(super) enum Panel {
    #[default]
    Session,
    Manager,
    Compare(usize),
}

#[derive(Default)]
pub(super) struct Ui {
    pub panel: Panel,
    pub help_query: String,
    pub help: Option<u16>,
    pub prompt: Option<(Prompt, String)>,
    pub message: &'static str,
    pub prefs: Preferences,
    pub saved: Option<Packet>,
    closed: Option<PathBuf>,
    confirm_close: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Prompt {
    Label,
    Note,
    Search,
    Open,
    Save,
    Load,
    Export,
    Html,
    Help,
}

impl Prompt {
    pub(super) const fn title(self) -> &'static str {
        match self {
            Self::Label => "Label",
            Self::Note => "Note",
            Self::Search => "Search",
            Self::Open => "Open capture",
            Self::Save => "New workspace",
            Self::Load => "Load workspace",
            Self::Help => "Find shortcut",
            Self::Html => "New HTML file",
            Self::Export => "New stats file",
        }
    }

    pub(super) const fn limit(self) -> usize {
        match self {
            Self::Label => 24,
            Self::Note | Self::Search | Self::Help => 120,
            _ => 1024,
        }
    }
}

impl Fleet {
    pub(super) fn key(&mut self, key: KeyEvent) -> Option<RunOutcome> {
        if key.kind == KeyEventKind::Release {
            return None;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Some(RunOutcome::Interrupted);
        }
        if self.ui.prompt.is_some() {
            self.edit(key);
            return None;
        }
        let code = self.ui.navigation_key(key)?;
        self.ui.message = "";
        let confirmed = std::mem::take(&mut self.ui.confirm_close);
        let count = self.sessions.len();
        if !self.sessions.get(self.selected)?.state.live && self.offline_key(code) {
            return None;
        }
        let session = self.sessions.get_mut(self.selected)?;
        match code {
            KeyCode::Tab | KeyCode::Right => self.selected = (self.selected + 1) % count,
            KeyCode::BackTab | KeyCode::Left => self.selected = (self.selected + count - 1) % count,
            KeyCode::Esc | KeyCode::Char('q') => return Some(self.outcome()),
            KeyCode::Char('?') => self.ui.help = Some(0),
            KeyCode::Char('h') => self.ui.prefs.contrast ^= true,
            KeyCode::Char('i') => self.ui.prefs.inverted_jk ^= true,
            KeyCode::Char(' ') if !session.state.live && session.active.is_some() => {
                session.account_time(Instant::now());
                session.paused ^= true;
            }
            KeyCode::Char('s') => session.stop(Instant::now()),
            KeyCode::Char('l') => {
                self.ui.prompt = Some((Prompt::Label, session.review.label.clone()));
            }
            KeyCode::Char('e') => self.prompt(Prompt::Export),
            KeyCode::Char('g') => session.review.page = Page::Overview,
            KeyCode::Char('t') => session.review.page = Page::Timeline,
            KeyCode::Char('x')
                if !confirmed
                    && !session.state.live
                    && count > 1
                    && (!session.review.notes.is_empty() || !session.review.label.is_empty()) =>
            {
                self.ui.confirm_close = true;
                self.ui.message = "Press x again to discard notes and label";
            }
            KeyCode::Char('p' | 'o' | 'r' | 'x' | 'w' | 'u') if !session.state.live => {
                self.file_command(code);
            }
            _ if !matches!(self.ui.panel, Panel::Session) => {}
            _ if session.review.page == Page::Packets => session.packet_key(code, &mut self.ui),
            _ => session.state.navigate(code),
        }
        None
    }

    fn offline_key(&mut self, code: KeyCode) -> bool {
        let ui = &mut self.ui;
        let last = self.sessions.len().saturating_sub(1);
        match code {
            KeyCode::Char('m') => ui.panel = Panel::Manager,
            KeyCode::Char('c') => ui.panel = Panel::Compare(1),
            KeyCode::Enter => ui.panel = Panel::Session,
            KeyCode::Char('p' | 'g' | 't' | 'o' | 'u') => {
                ui.panel = Panel::Session;
                return false;
            }
            KeyCode::Char('S') => {
                let now = Instant::now();
                for session in &mut self.sessions {
                    session.stop(now);
                }
                ui.message = "Stopped all · results retained";
            }
            KeyCode::Char('E') => self.prompt(Prompt::Html),
            KeyCode::Char('H') => {
                ui.prefs.contrast = false;
                ui.prefs.theme = match ui.prefs.theme {
                    Theme::Dark => Theme::Light,
                    Theme::Light => Theme::Mono,
                    Theme::Mono => Theme::Dark,
                };
                ui.message = match ui.prefs.theme {
                    Theme::Dark => "Dark",
                    Theme::Light => "Light",
                    Theme::Mono => "Monochrome",
                };
            }
            KeyCode::Char('+') => {
                ui.prefs.extra_rows = ui.prefs.extra_rows.saturating_add(1).min(MAX_EXTRA_ROWS);
            }
            KeyCode::Char('-') => ui.prefs.extra_rows = ui.prefs.extra_rows.saturating_sub(1),
            _ => match &mut ui.panel {
                Panel::Session => return false,
                Panel::Manager => {
                    let Some(next) = row_target(code, self.selected, last + 1) else {
                        return false;
                    };
                    self.selected = next;
                }
                Panel::Compare(offset) => {
                    let Some(next) = row_target(code, *offset - 1, last) else {
                        return false;
                    };
                    *offset = next + 1;
                }
            },
        }
        true
    }

    fn prompt(&mut self, kind: Prompt) {
        self.ui.prompt = Some((kind, String::new()));
    }

    fn file_command(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('o') => self.prompt(Prompt::Open),
            KeyCode::Char('w') => self.prompt(Prompt::Save),
            KeyCode::Char('u') => self.prompt(Prompt::Load),
            KeyCode::Char('p') => {
                if let Some(s) = self.sessions.get_mut(self.selected) {
                    s.review.page = Page::Packets;
                }
            }
            KeyCode::Char('x') if self.sessions.len() > 1 => {
                self.ui.closed = self.sessions.remove(self.selected).path;
                self.selected = self.selected.min(self.sessions.len() - 1);
                self.cursor = 0;
                self.ui.message = "Closed · r reopen (annotations cleared)";
            }
            KeyCode::Char('x') => self.ui.message = "Last session · o open another or q quit",
            KeyCode::Char('r') => {
                if let Some(path) = self.ui.closed.take() {
                    self.open_file(path);
                } else if let Some(session) = self.sessions.get_mut(self.selected)
                    && let Some(path) = session.path.clone()
                {
                    if session.review.notes.is_empty() && session.review.label.is_empty() {
                        *session = Session::start(&SurveyInput::File(path));
                    } else {
                        self.ui.message = "Annotated session · use o to open a copy";
                    }
                }
            }
            _ => {}
        }
    }

    fn open_file(&mut self, path: PathBuf) {
        if self.sessions.len() >= super::SESSION_LIMIT {
            self.ui.message = "Eight sessions · close one first";
            self.ui.closed = Some(path);
            return;
        }
        self.selected = self.sessions.len();
        self.sessions.push(Session::start(&SurveyInput::File(path)));
    }

    fn edit(&mut self, key: KeyEvent) {
        let Some((kind, text)) = &mut self.ui.prompt else {
            return;
        };
        match key.code {
            KeyCode::Esc => self.ui.prompt = None,
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => text.clear(),
            KeyCode::Char(c) if !c.is_control() && text.len() + c.len_utf8() <= kind.limit() => {
                text.push(c);
            }
            KeyCode::Enter if key.kind == KeyEventKind::Press => {
                if let Some((kind, value)) = self.ui.prompt.take() {
                    self.submit(kind, value);
                }
            }
            _ => {}
        }
    }

    fn submit(&mut self, kind: Prompt, value: String) {
        let Some(session) = self.sessions.get_mut(self.selected) else {
            return;
        };
        match kind {
            Prompt::Help => {
                self.ui.help_query = value;
                self.ui.help = Some(0);
            }
            Prompt::Label => session.review.label = value,
            Prompt::Search => {
                session.review.query = value;
                session.review.node = 0;
            }
            Prompt::Note => {
                if let Some(packet) = session.current() {
                    session.review.notes.insert(packet.number, value);
                }
            }
            Prompt::Open => self.open_file(value.into()),
            Prompt::Load | Prompt::Save | Prompt::Export | Prompt::Html => {
                self.ui.message = workspace::apply(self, kind, Path::new(&value))
                    .unwrap_or("File error · check name, format and permissions");
            }
        }
    }
}

impl Session {
    fn current(&self) -> Option<&Packet> {
        let rows = self.review.visible(&self.state.packets);
        rows.get(self.review.position(&rows)).copied()
    }

    fn packet_key(&mut self, code: KeyCode, ui: &mut Ui) {
        let review = &mut self.review;
        let rows = review.visible(&self.state.packets);
        let index = review.position(&rows);
        let packet = rows.get(index).copied();
        match code {
            KeyCode::Char('/') => ui.prompt = Some((Prompt::Search, String::new())),
            KeyCode::Char('f') => {
                review.filter = match review.filter {
                    Filter::All => Filter::Review,
                    Filter::Review => Filter::Marked,
                    Filter::Marked => Filter::All,
                }
            }
            KeyCode::Char('a') => {
                // The first visible packet may still be selected implicitly
                if let Some(p) = packet {
                    review.selected = p.number;
                }
                review.sort = match review.sort {
                    Sort::Number => Sort::Size,
                    Sort::Size => Sort::Protocol,
                    Sort::Protocol => Sort::Number,
                }
            }
            KeyCode::Char('v') => ui.saved = packet.cloned(),
            KeyCode::Char('b') => {
                if let Some(p) = packet {
                    ui.bookmark(review.notes.entry(p.number));
                }
            }
            KeyCode::Char('n') => {
                if let Some(p) = packet {
                    review.selected = p.number;
                    ui.prompt = Some((
                        Prompt::Note,
                        review.notes.get(&p.number).cloned().unwrap_or_default(),
                    ));
                }
            }
            KeyCode::Char('{' | '}') => {
                if let Some(p) = malformed(&rows, index, code) {
                    review.selected = p.number;
                    review.node = 0;
                } else {
                    ui.message = "No visible malformed records";
                }
            }
            KeyCode::Char('[') => review.node = review.node.saturating_sub(1),
            KeyCode::Char(']') => {
                if let Some(p) = packet {
                    review.node = (review.node + 1).min(p.tree().len() - 1);
                }
            }
            _ => {
                let Some(target) = row_target(code, index, rows.len()) else {
                    return;
                };
                if let Some(p) = rows.get(target) {
                    review.selected = p.number;
                    review.node = 0;
                }
            }
        }
    }
}

impl Ui {
    fn bookmark(&mut self, entry: std::collections::btree_map::Entry<'_, u64, String>) {
        match entry {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(String::new());
            }
            std::collections::btree_map::Entry::Occupied(entry) if entry.get().is_empty() => {
                entry.remove();
            }
            std::collections::btree_map::Entry::Occupied(_) => {
                self.message = "Clear note before removing bookmark";
            }
        }
    }

    // Only navigation may repeat. Holding a key must never close multiple sessions
    fn navigation_key(&mut self, key: KeyEvent) -> Option<KeyCode> {
        if let Some(scroll) = &mut self.help {
            match key.code {
                KeyCode::Char('/') => self.prompt = Some((Prompt::Help, String::new())),
                KeyCode::Down | KeyCode::Char('j') => {
                    *scroll = (*scroll + 1).min(
                        u16::try_from(super::panels::help_lines(&self.help_query).count())
                            .unwrap_or(u16::MAX)
                            .saturating_sub(1),
                    );
                }
                KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                KeyCode::Esc | KeyCode::Char('?' | 'q') => {
                    self.help = None;
                    self.help_query.clear();
                }
                _ => {}
            }
            return None;
        }
        let code = match key.code {
            KeyCode::Char('j') if self.prefs.inverted_jk => KeyCode::Up,
            KeyCode::Char('k') if self.prefs.inverted_jk => KeyCode::Down,
            c => c,
        };
        if key.kind == KeyEventKind::Repeat
            && !matches!(
                code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::Char('j' | 'k')
                    | KeyCode::PageUp
                    | KeyCode::PageDown
            )
        {
            return None;
        }
        Some(code)
    }
}

fn row_target(code: KeyCode, index: usize, count: usize) -> Option<usize> {
    let last = count.saturating_sub(1);
    Some(match code {
        KeyCode::Home => 0,
        KeyCode::End => last,
        KeyCode::Up | KeyCode::Char('k') => index.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => (index + 1).min(last),
        KeyCode::PageUp => index.saturating_sub(10),
        KeyCode::PageDown => (index + 10).min(last),
        _ => return None,
    })
}

// Visit the current record last so a single match wraps back to itself
fn malformed<'a>(rows: &[&'a Packet], index: usize, code: KeyCode) -> Option<&'a Packet> {
    let (before, after) = rows.split_at(index);
    if code == KeyCode::Char('{') {
        before
            .iter()
            .rev()
            .chain(after.iter().rev())
            .copied()
            .find(|p| p.malformed)
    } else {
        rows.iter()
            .cycle()
            .skip(index + 1)
            .take(rows.len())
            .copied()
            .find(|p| p.malformed)
    }
}
