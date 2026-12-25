use super::support::{fragment, tcp};
use l2_capture::CapturedFrame;
use l2_workbench::reconstruction::{Coverage, Limits, ReconstructionReport, Reconstructor, Stream};

pub use crate::support::TestResult;
pub fn with_ack(pkt: &CapturedFrame, value: u32) -> TestResult<CapturedFrame> {
    let mut bytes = pkt.bytes().to_vec();
    bytes
        .get_mut(42..46)
        .ok_or("missing acknowledgement field")?
        .copy_from_slice(&value.to_be_bytes());
    Ok(CapturedFrame::new(bytes, pkt.metadata().clone())?)
}

pub fn truncated_frame(pkt: &CapturedFrame, missing: usize) -> TestResult<CapturedFrame> {
    let mut bytes = pkt.bytes().to_vec();
    bytes.truncate(bytes.len().checked_sub(missing).ok_or("invalid snaplen")?);
    Ok(CapturedFrame::new(bytes, pkt.metadata().clone())?)
}

pub fn udp_frag_hdr() -> TestResult<CapturedFrame> {
    fragment(0x2000, &[0x9c, 0x40, 0x23, 0x45, 0, 14, 0, 0])
}

pub fn first_stream(report: &ReconstructionReport) -> TestResult<&Stream> {
    report
        .sessions
        .first()
        .and_then(|s| s.directions.first())
        .ok_or_else(|| "missing stream".into())
}

pub fn first_coverage(report: &ReconstructionReport) -> TestResult<&Coverage> {
    first_stream(report)?
        .coverage
        .as_ref()
        .ok_or_else(|| "missing coverage".into())
}

pub fn run_frames(
    limits: Option<Limits>,
    frames: &[CapturedFrame],
) -> TestResult<ReconstructionReport> {
    let mut engine = match limits {
        Some(lim) => Reconstructor::with_limits(lim)?,
        None => Reconstructor::new(),
    };
    for (idx, pkt) in frames.iter().enumerate() {
        engine.observe(u32::try_from(idx + 1)?, pkt)?;
    }
    Ok(engine.finish()?)
}

pub fn run_tcp_with(
    limits: Option<Limits>,
    segs: &[(bool, u32, u8, &[u8])],
) -> TestResult<ReconstructionReport> {
    let mut frames = Vec::with_capacity(segs.len());
    for &(rev, seq, flags, payload) in segs {
        frames.push(tcp(rev, seq, flags, payload)?);
    }
    run_frames(limits, &frames)
}
