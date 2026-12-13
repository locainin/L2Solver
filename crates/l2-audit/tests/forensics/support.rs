use l2_audit::{Policy, Report, ResourceLimit, Survey, SurveyLimits};
use l2_capture::{CaptureMetadata, CapturedFrame, Direction, FcsStatus, InterfaceId, VlanAuxData};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
pub const FIRST_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub const SECOND_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
pub const CLIENT_MAC: [u8; 6] = [2, 0, 0, 0, 0, 3];
pub const ADDRESS: [u8; 4] = [192, 0, 2, 1];

pub fn ethernet(src: [u8; 6], dst: [u8; 6], field: u16, body: &[u8]) -> Vec<u8> {
    let mut b = dst.to_vec();
    b.extend_from_slice(&src);
    b.extend_from_slice(&field.to_be_bytes());
    b.extend_from_slice(body);
    b
}

pub fn arp(src: [u8; 6], claimed: [u8; 6], addr: [u8; 4]) -> Vec<u8> {
    let mut body = vec![0, 1, 8, 0, 6, 4, 0, 1];
    body.extend_from_slice(&claimed);
    body.extend_from_slice(&addr);
    body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 192, 0, 2, 9]);
    ethernet(src, [0xff; 6], 0x0806, &body)
}

pub fn traffic(dst: [u8; 6], addr: [u8; 4]) -> Vec<u8> {
    // A complete UDP envelope keeps endpoint tests independent of service fingerprints
    let mut body = vec![0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 3];
    body.extend_from_slice(&addr);
    body.extend_from_slice(&[0x30, 0x39, 0x01, 0xbb, 0, 8, 0, 0]);
    ethernet(CLIENT_MAC, dst, 0x0800, &body)
}

pub fn tagged(bytes: &[u8], tci: u16) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = bytes.get(..12).ok_or("short Ethernet fixture")?.to_vec();
    out.extend_from_slice(&[0x81, 0]);
    out.extend_from_slice(&tci.to_be_bytes());
    out.extend_from_slice(bytes.get(12..).ok_or("short Ethernet fixture")?);
    Ok(out)
}

pub fn cap_meta(
    bytes: Vec<u8>,
    iface: (u32, u32),
    vlan_aux: Option<VlanAuxData>,
    fcs: FcsStatus,
) -> Result<CapturedFrame, Box<dyn std::error::Error>> {
    let len = u32::try_from(bytes.len())?;
    let id = InterfaceId {
        section: iface.0,
        index: iface.1,
    };
    let meta = CaptureMetadata::new(id, len, None, None, Direction::Unknown, vlan_aux, fcs);
    Ok(CapturedFrame::new(bytes, meta)?)
}

pub fn cap(bytes: Vec<u8>, index: u32) -> Result<CapturedFrame, Box<dyn std::error::Error>> {
    cap_meta(bytes, (0, index), None, FcsStatus::Unknown)
}

pub fn cap_fcs(
    bytes: Vec<u8>,
    fcs: FcsStatus,
) -> Result<CapturedFrame, Box<dyn std::error::Error>> {
    cap_meta(bytes, (0, 0), None, fcs)
}

pub fn assess_with(
    limits: SurveyLimits,
    packets: impl IntoIterator<Item = CapturedFrame>,
) -> Result<Report, Box<dyn std::error::Error>> {
    let mut survey = Survey::with_limits(limits);
    for packet in packets {
        survey.observe(&packet)?;
    }
    Ok(survey.finish(&Policy::default())?)
}

pub fn assess_limit_frames(
    limits: SurveyLimits,
    frames: impl IntoIterator<Item = Vec<u8>>,
) -> Result<Report, Box<dyn std::error::Error>> {
    let packets = frames
        .into_iter()
        .map(|b| cap(b, 0))
        .collect::<Result<Vec<_>, _>>()?;
    assess_with(limits, packets)
}

pub fn assess(
    packets: impl IntoIterator<Item = CapturedFrame>,
) -> Result<Report, Box<dyn std::error::Error>> {
    assess_with(SurveyLimits::default(), packets)
}

pub fn assess_frames(
    frames: impl IntoIterator<Item = Vec<u8>>,
) -> Result<Report, Box<dyn std::error::Error>> {
    assess_limit_frames(SurveyLimits::default(), frames)
}

#[track_caller]
pub fn assert_empty<T: std::fmt::Debug>(values: &[T]) {
    assert_eq!(values.len(), 0, "expected empty slice, got {values:?}");
}

#[track_caller]
pub fn assert_evidence(report: &Report, sequences: &[u64]) {
    for seq in sequences {
        assert!(
            report.evidence_refs.iter().any(|r| r.sequence == *seq),
            "missing evidence for packet {seq}"
        );
    }
}

#[track_caller]
pub fn assert_limited(report: &Report, limit: ResourceLimit) {
    assert!(report.resource_limits.is_reached(limit));
    assert!(!report.collection_complete());
}
