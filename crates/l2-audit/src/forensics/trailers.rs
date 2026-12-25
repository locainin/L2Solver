use super::{TrailingData, TrailingProtocol, model::ScopeKey, tracker::ForensicTracker};
use crate::ResourceLimitStatus;
use l2_capture::{CapturedFrame, FcsStatus};

impl ForensicTracker {
    #[expect(
        clippy::too_many_arguments,
        reason = "Trailer recording tracks packet scope, framing, and retention bounds explicitly"
    )]
    pub(super) fn trailer(
        &mut self,
        scope: ScopeKey,
        source: &CapturedFrame,
        protocol: TrailingProtocol,
        bytes: &[u8],
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        if bytes.is_empty() {
            return false;
        }
        if source.metadata().fcs() != FcsStatus::Absent {
            // Unknown or declared-present FCS prevents attributing the trailing range to data
            self.trailer_frames_unchecked += 1;
            return false;
        }
        self.record_trailer(
            scope,
            protocol,
            (source.captured_len() - bytes.len(), bytes),
            packet,
            can_reference,
            status,
        )
    }

    pub(super) fn record_trailer(
        &mut self,
        scope: ScopeKey,
        protocol: TrailingProtocol,
        (offset, bytes): (usize, &[u8]),
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        let nonzero_bytes = bytes.iter().filter(|byte| **byte != 0).count();
        if nonzero_bytes == 0 || !self.try_reserve_new(can_reference, status) {
            return false;
        }
        self.trailing_data.push(TrailingData {
            scope: scope.into_scope(),
            protocol,
            packet,
            offset,
            length: bytes.len(),
            nonzero_bytes,
        });
        true
    }
}
