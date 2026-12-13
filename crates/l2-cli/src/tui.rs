//! Read-only capture review with bounded metadata and no raw payload display

mod controls;
mod details;
mod overview;
mod packet;
mod panels;
mod session;
mod source;
mod timeline;
mod view;
mod workspace;

use crate::{outcome::RunOutcome, report, wifi};
use crossterm::event::{self, Event, KeyCode};
use l2_cli::arguments::SurveyInput;
use l2_discovery::{FingerprintStatus, Protocol};
use l2_io::CapturedFrame;
use session::{Fleet, Session};
use sha2::{Digest, Sha256};
use source::Source;
use std::{
    error::Error,
    io::{self, IsTerminal},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use wifi_discovery::{ObservationStatus, Survey};

const SESSION_LIMIT: usize = 8;

#[derive(Default)]
struct Dashboard {
    lengths: overview::Lengths,
    packets: Vec<packet::Packet>,
    digest: Sha256,
    timeline: timeline::Timeline,
    failure: Option<&'static str>,
    frames: u64,
    issues: u64,
    elapsed: Duration,
    rows: Vec<Row>,
    selected: usize,
    source_gap: Option<bool>,
    live: bool,
    wireless_gap: bool,
    #[cfg(feature = "live")]
    quality: Option<crate::completion::LiveCaptureQuality>,
}

#[derive(Default)]
struct Row {
    details: details::Details,
    invalid: u64,
    truncated: u64,
    unresolved: u64,
    name: &'static str,
    frames: u64,
    issues: u64,
    first: u64,
    last: u64,
}

impl Dashboard {
    fn observe(&mut self, frame: &CapturedFrame, wireless: &mut Survey) {
        self.frames += 1;
        let (name, status, assessment) = wifi::observe_wireless(wireless, frame, self.frames)
            .map_or_else(
                || {
                    let assessment =
                        report::assess_with_link_type(frame.metadata().link_type(), frame.bytes());
                    let (name, status) = classify(&assessment);
                    (name, status, Some(assessment))
                },
                |status| {
                    (
                        "Wi-Fi",
                        match status {
                            ObservationStatus::Observed => FingerprintStatus::Observed,
                            ObservationStatus::Malformed | ObservationStatus::NonCanonical => {
                                FingerprintStatus::Malformed
                            }
                            _ => FingerprintStatus::Unsupported,
                        },
                        None,
                    )
                },
            );
        // A truncated and malformed frame contributes only once to the review count
        let truncated = frame.is_truncated() || status == FingerprintStatus::Truncated;
        let issue = u64::from(truncated || status != FingerprintStatus::Observed);
        self.issues += issue;
        let timestamp = frame
            .metadata()
            .timestamp()
            .map(crate::replay_time::nanoseconds);
        self.timeline.include(timestamp, issue);
        if !self.live {
            // Length totals cover the entire replay, including records beyond the retained prefix
            self.lengths.include(frame.captured_len());
            // Bind workspace annotations to frame order and contents without storing source paths
            self.digest
                .update(frame.metadata().link_type().raw().to_le_bytes());
            self.digest
                .update(frame.metadata().original_len().to_le_bytes());
            // Use fixed-width fields and a sentinel outside the capture timestamp range
            self.digest
                .update(timestamp.unwrap_or(i128::MIN).to_le_bytes());
            self.digest
                .update((frame.captured_len() as u64).to_le_bytes());
            self.digest.update(frame.bytes());
            if self.packets.len() < packet::LIMIT {
                self.packets.push(packet::Packet::project(
                    self.frames,
                    frame,
                    name,
                    status,
                    assessment.as_ref(),
                ));
            }
        }
        // First-seen order keeps selection stable as new families appear
        let row = if let Some(row) = self.rows.iter_mut().find(|row| row.name == name) {
            row
        } else {
            self.rows.push_mut(Row {
                name,
                first: self.frames,
                ..Row::default()
            })
        };
        if let Some(assessment) = assessment {
            row.details.include(&assessment);
        }
        row.frames += 1;
        row.issues += issue;
        row.last = self.frames;
        row.truncated += u64::from(truncated);
        row.invalid += u64::from(status == FingerprintStatus::Malformed);
        row.unresolved += u64::from(status == FingerprintStatus::Unsupported);
    }

    fn finish_wireless(&mut self, inventory: &Survey) {
        // Conflicting observations can make individually valid advertisements incomplete
        if self.rows.iter().any(|row| row.name == "Wi-Fi") {
            self.wireless_gap = wifi_audit::passive_coverage(inventory).status()
                != wifi_audit::CoverageStatus::Tested;
        }
    }

    const fn finish(&mut self, summary: l2_pcap::CollectionSummary) {
        // PCAPNG can declare loss after the final packet
        self.source_gap = Some(l2_audit::capture_collection::reports_incomplete_collection(
            summary,
        ));
    }

    #[cfg(feature = "live")]
    const fn finish_live(&mut self, quality: crate::completion::LiveCaptureQuality) {
        self.source_gap = Some(!quality.supports_complete_collection());
        self.quality = Some(quality);
    }

    const fn outcome(&self) -> RunOutcome {
        if self.failure.is_some() {
            return RunOutcome::Incomplete;
        }
        match self.source_gap {
            None => RunOutcome::Interrupted,
            Some(false) if self.frames > 0 && self.issues == 0 && !self.wireless_gap => {
                RunOutcome::Completed
            }
            Some(_) => RunOutcome::Incomplete,
        }
    }

    fn navigate(&mut self, code: KeyCode) {
        let last = self.rows.len().saturating_sub(1);
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.selected = (self.selected + 1).min(last),
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = last,
            _ => {}
        }
    }
}

fn classify(assessment: &report::Assessment<'_>) -> (&'static str, FingerprintStatus) {
    let status = match assessment.status {
        report::Status::Parsed => FingerprintStatus::Observed,
        report::Status::Malformed | report::Status::Invalid => FingerprintStatus::Malformed,
        report::Status::Unsupported => FingerprintStatus::Unsupported,
    };
    if assessment.lldp.is_some() {
        return (Protocol::Lldp.as_str(), status);
    }
    if assessment.stp.is_some() {
        return (Protocol::Stp.as_str(), status);
    }
    let Some(network) = &assessment.network else {
        return ("Undecoded", status);
    };
    if let Some(tag) = network.ethernet().and_then(l2_discovery::fingerprint) {
        return (
            tag.protocol.as_str(),
            if tag.status == FingerprintStatus::Observed && assessment.diagnostic.is_some() {
                status
            } else {
                tag.status
            },
        );
    }
    // Keep ordinary IP traffic separate from unresolved decoder errors
    match network.protocol() {
        0x0800 => ("IPv4", status),
        0x86dd => ("IPv6", status),
        _ => ("Other", FingerprintStatus::Unsupported),
    }
}

// Wall-clock processing throughput excludes time spent paused or browsing results
fn rate(count: u64, elapsed: Duration) -> u128 {
    (u128::from(count) * 1_000_000_000)
        .checked_div(elapsed.as_nanos())
        .unwrap_or_default()
}

pub fn run(inputs: &[SurveyInput]) -> Result<RunOutcome, Box<dyn Error>> {
    static CANCELLED: AtomicBool = AtomicBool::new(false);
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("tui requires interactive stdin and stdout".into());
    }
    if !(1..=SESSION_LIMIT).contains(&inputs.len())
        || inputs.windows(2).any(|pair| {
            matches!(
                pair,
                [SurveyInput::File(_), SurveyInput::Live { .. }]
                    | [SurveyInput::Live { .. }, SurveyInput::File(_)]
            )
        })
    {
        return Err("tui requires one to eight files or one to eight live interfaces".into());
    }
    let sessions = inputs.iter().map(Session::start).collect();
    // Raw mode delivers keyboard Ctrl-C as a key, external SIGINT still needs cleanup
    ctrlc::set_handler(|| CANCELLED.store(true, Ordering::Relaxed))?;
    // try_init installs panic restoration but can also fail after entering raw mode
    let result = ratatui::try_init()
        .map_err(Box::<dyn Error>::from)
        .and_then(|mut terminal| interact(&mut terminal, Fleet::new(sessions), &CANCELLED));
    ratatui::try_restore()?;
    result
}

fn interact(
    terminal: &mut ratatui::DefaultTerminal,
    mut fleet: Fleet,
    cancelled: &AtomicBool,
) -> Result<RunOutcome, Box<dyn Error>> {
    let mut redraw = true;
    let mut last_draw = Instant::now();
    let mut timeout = Duration::ZERO;
    while !cancelled.load(Ordering::Relaxed) {
        // Refresh idle live rates while limiting redraw cost during fast replay
        if redraw || last_draw.elapsed() >= Duration::from_millis(150) {
            terminal.draw(|frame| view::draw_sessions(frame, &fleet))?;
            last_draw = Instant::now();
            redraw = false;
        }
        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()?
                && let Some(outcome) = fleet.key(key)
            {
                return Ok(outcome);
            }
            redraw = true;
        }
        timeout = if fleet.advance(1024) {
            Duration::ZERO
        } else if fleet
            .sessions
            .iter()
            .any(|s| s.active.is_some() && !s.paused)
        {
            Duration::from_millis(20)
        } else {
            Duration::from_millis(150)
        };
    }
    Ok(RunOutcome::Interrupted)
}

#[cfg(test)]
#[path = "../tests/tui/mod.rs"]
mod tests;
