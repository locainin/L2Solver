//! Independent source lifetimes and round-robin polling

use super::{Dashboard, RunOutcome, Source};
use super::{controls::Ui, packet::Review};
use l2_cli::arguments::SurveyInput;
use std::path::PathBuf;
use std::{
    error::Error,
    task::Poll,
    time::{Duration, Instant},
};
use wifi_discovery::{Survey, SurveyLimits};

pub(super) struct Session {
    pub(super) path: Option<PathBuf>,
    pub(super) review: Review,
    pub(super) state: Dashboard,
    pub(super) active: Option<(Source, Survey)>,
    pub(super) paused: bool,
    started: Instant,
}

impl Session {
    pub(super) fn start(input: &SurveyInput) -> Self {
        Self::open(input).unwrap_or_else(|_| Self {
            state: Dashboard {
                failure: Some("Open error"),
                live: matches!(input, SurveyInput::Live { .. }),
                ..Dashboard::default()
            },
            path: Self::path(input),
            review: Review::default(),
            active: None,
            paused: false,
            started: Instant::now(),
        })
    }

    fn path(input: &SurveyInput) -> Option<PathBuf> {
        match input {
            SurveyInput::File(path) => Some(path.clone()),
            SurveyInput::Live { .. } => None,
        }
    }

    pub(super) fn open(input: &SurveyInput) -> Result<Self, Box<dyn Error>> {
        let source = Source::open(input)?;
        Ok(Self {
            path: Self::path(input),
            review: Review::default(),
            state: Dashboard {
                live: source.is_live(),
                ..Dashboard::default()
            },
            active: Some((source, Survey::new(SurveyLimits::default())?)),
            paused: false,
            started: Instant::now(),
        })
    }

    pub(super) const fn status(&self) -> &'static str {
        match self.state.outcome() {
            _ if self.state.failure.is_some() => "Error",
            RunOutcome::Completed => "Done",
            RunOutcome::Incomplete | RunOutcome::Findings => "Review",
            RunOutcome::Interrupted if self.active.is_none() => "Stopped",
            RunOutcome::Interrupted if self.paused => "Paused",
            RunOutcome::Interrupted => "Reading",
        }
    }

    pub(super) fn stop(&mut self, now: Instant) {
        self.account_time(now);
        self.active = None;
        self.paused = false;
    }

    pub(super) fn account_time(&mut self, now: Instant) {
        if self.active.is_some() && !self.paused {
            self.state.elapsed += now.duration_since(self.started);
        }
        self.started = now;
    }

    fn step(&mut self) -> Result<bool, Box<dyn Error>> {
        let Some((source, wireless)) = &mut self.active else {
            return Ok(false);
        };
        if self.paused {
            return Ok(false);
        }
        let result = source.poll(&mut self.state)?;
        match result {
            Poll::Pending => return Ok(false),
            Poll::Ready(Some(frame)) => self.state.observe(&frame, wireless),
            Poll::Ready(None) => {
                self.state.finish_wireless(wireless);
                self.account_time(Instant::now());
                // Release the reader and wireless inventory at EOF
                self.active = None;
            }
        }
        Ok(true)
    }
}

pub(super) struct Fleet {
    pub(super) sessions: Vec<Session>,
    pub(super) selected: usize,
    pub(super) cursor: usize,
    pub(super) ui: Ui,
}

impl Fleet {
    pub(super) fn new(sessions: Vec<Session>) -> Self {
        Self {
            sessions,
            selected: 0,
            cursor: 0,
            ui: Ui::default(),
        }
    }

    pub(super) fn outcome(&self) -> RunOutcome {
        let mut outcome = RunOutcome::Completed;
        for session in &self.sessions {
            match session.state.outcome() {
                RunOutcome::Interrupted => return RunOutcome::Interrupted,
                RunOutcome::Completed => {}
                _ => outcome = RunOutcome::Incomplete,
            }
        }
        outcome
    }

    pub(super) fn advance(&mut self, budget: usize) -> bool {
        let start = Instant::now();
        let mut progress = false;
        let mut idle = 0;
        // Carry the cursor across time slices so a busy file cannot starve its peers
        for _ in 0..budget {
            let count = self.sessions.len();
            let Some(session) = self.sessions.get_mut(self.cursor) else {
                break;
            };
            self.cursor = (self.cursor + 1) % count;
            // Keep partial counts and release only the failed reader
            if session.step().unwrap_or_else(|_| {
                session.account_time(Instant::now());
                session.state.failure = Some("Read error");
                session.active = None;
                false
            }) {
                progress = true;
                idle = 0;
            } else {
                idle += 1;
            }
            // A full idle round includes paused, finished and pending live sources
            if idle == self.sessions.len() || start.elapsed() >= Duration::from_millis(40) {
                break;
            }
        }
        let now = Instant::now();
        for session in &mut self.sessions {
            session.account_time(now);
        }
        progress
    }
}
