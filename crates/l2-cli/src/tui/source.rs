//! Adapt regular-file replay and bounded receive-only polling to the same UI loop

use super::Dashboard;
use crate::input;
use l2_cli::arguments::SurveyInput;
use l2_io::{CapturedFrame, LinkIo, ReplayLink};
use std::{error::Error, path::Path, task::Poll};

pub(super) enum Source {
    File(Box<ReplayLink<input::CaptureReader>>),
    #[cfg(feature = "live")]
    Live(Box<l2_helper::CaptureClient>, l2_cli::arguments::LiveLimit),
}

impl Source {
    pub(super) fn open(input: &SurveyInput) -> Result<Self, Box<dyn Error>> {
        match input {
            SurveyInput::File(path) if path == Path::new("-") => {
                Err("tui reserves stdin for keyboard input".into())
            }
            SurveyInput::File(path) => Ok(Self::File(Box::new(ReplayLink::new(input::capture(
                path,
            )?)?))),
            #[cfg(feature = "live")]
            SurveyInput::Live { interface, limit } => {
                let link = l2_helper::CaptureClient::open_with_limits(
                    interface,
                    limit.packet_ceiling(),
                    limit.duration_ceiling(),
                )?;
                Ok(Self::Live(Box::new(link), *limit))
            }
            #[cfg(not(feature = "live"))]
            SurveyInput::Live { .. } => Err("live capture requires the live feature".into()),
        }
    }

    pub(super) const fn is_live(&self) -> bool {
        !matches!(self, Self::File(_))
    }

    pub(super) fn poll(
        &mut self,
        state: &mut Dashboard,
    ) -> Result<Poll<Option<CapturedFrame>>, Box<dyn Error>> {
        match self {
            Self::File(link) => {
                let frame = link.recv()?;
                if frame.is_none() {
                    state.finish(link.collection_summary());
                }
                Ok(Poll::Ready(frame))
            }
            #[cfg(feature = "live")]
            Self::Live(link, limit) => {
                let result = link.try_recv()?;
                // Only a terminal read can establish which ceiling stopped collection
                if matches!(result, Poll::Ready(None)) {
                    state.finish_live(crate::completion::LiveCaptureQuality::from_statistics(
                        link.stop_reason(),
                        limit.duration_is_goal(),
                        link.statistics()?,
                    ));
                }
                Ok(result)
            }
        }
    }
}
