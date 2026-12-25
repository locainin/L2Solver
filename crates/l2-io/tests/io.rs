// Consolidated integration test binary for l2-io
use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use std::error::Error;

#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

fn unknown_frame(bytes: &[u8], original_len: usize) -> Result<CapturedFrame, Box<dyn Error>> {
    Ok(CapturedFrame::new(
        bytes.to_vec(),
        CaptureMetadata::unknown(
            InterfaceId {
                section: 0,
                index: 0,
            },
            u32::try_from(original_len)?,
        ),
    )?)
}

#[path = "io/events.rs"]
mod events;
#[path = "io/link.rs"]
mod link;
#[path = "io/link_type.rs"]
mod link_type;
#[path = "io/pcapng_recording.rs"]
mod pcapng_recording;
#[path = "io/pipe.rs"]
mod pipe;
#[path = "io/recording.rs"]
mod recording;
#[path = "io/replay.rs"]
mod replay;
