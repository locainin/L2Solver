use super::support::*;
use l2_audit::{ResourceLimit, SurveyLimits, TrailingProtocol};
use l2_capture::FcsStatus;

const UDP_TRAILER: [u8; 4] = [0, 0x55, 0xaa, 0];

fn udp_trailer(udp_len: u16, fragmented: bool, pad: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut b = traffic(SECOND_MAC, ADDRESS);
    b.get_mut(16..18)
        .ok_or("short IPv4")?
        .copy_from_slice(&32_u16.to_be_bytes());
    b.get_mut(38..40)
        .ok_or("short UDP")?
        .copy_from_slice(&udp_len.to_be_bytes());
    if fragmented {
        b.get_mut(20..22)
            .ok_or("short IPv4")?
            .copy_from_slice(&0x2000_u16.to_be_bytes());
    }
    b.extend_from_slice(&UDP_TRAILER);
    b.extend_from_slice(pad);
    Ok(b)
}

#[test]
fn ip_and_udp_trailers_respect_fcs_padding_and_quota() -> TestResult {
    let mut ip_tr = traffic(SECOND_MAC, ADDRESS);
    ip_tr.extend_from_slice(&UDP_TRAILER);
    let ip_rep = assess([cap_fcs(ip_tr, FcsStatus::Absent)?])?;
    let t = ip_rep
        .forensics
        .trailing_data
        .first()
        .ok_or("missing trailer")?;
    assert_eq!(
        (t.offset, t.length, t.nonzero_bytes, t.packet),
        (42, 4, 2, 1)
    );
    assert_evidence(&ip_rep, &[1]);
    assert!(ip_rep.findings.is_empty());

    let mut zero = traffic(SECOND_MAC, ADDRESS);
    zero.resize(60, 0);
    let mut nonzero = traffic(SECOND_MAC, ADDRESS);
    nonzero.extend_from_slice(&[1, 2, 3, 4]);
    let unchecked = assess([
        cap_fcs(zero, FcsStatus::Absent)?,
        cap_fcs(nonzero.clone(), FcsStatus::Unknown)?,
        cap_fcs(nonzero, FcsStatus::present(4)?)?,
    ])?;
    assert_empty(&unchecked.forensics.trailing_data);
    assert_eq!(unchecked.forensics.trailer_frames_unchecked, 2);

    let udp_rep = assess([cap_fcs(
        udp_trailer(8, false, &[0xee, 0])?,
        FcsStatus::Unknown,
    )?])?;
    let u = udp_rep
        .forensics
        .trailing_data
        .first()
        .ok_or("missing UDP trailer")?;
    assert_eq!(u.protocol, TrailingProtocol::Udp);
    assert_eq!(
        (u.offset, u.length, u.nonzero_bytes, u.packet),
        (42, 4, 2, 1)
    );
    assert_eq!(udp_rep.forensics.trailer_frames_unchecked, 1);
    assert_evidence(&udp_rep, &[1]);
    assert!(udp_rep.findings.is_empty());

    let ignored = assess([
        cap_fcs(udp_trailer(13, false, &[])?, FcsStatus::Unknown)?,
        cap_fcs(udp_trailer(8, true, &[])?, FcsStatus::Unknown)?,
    ])?;
    assert_empty(&ignored.forensics.trailing_data);
    assert_eq!(
        (
            ignored.forensics.ip_frames_seen,
            ignored.forensics.ip_frames_parsed
        ),
        (2, 2)
    );
    assert_eq!(ignored.forensics.trailer_frames_unchecked, 0);

    let bounded = assess_with(
        SurveyLimits::default().with_forensic_records(1)?,
        [cap_fcs(udp_trailer(8, false, &[])?, FcsStatus::Unknown)?],
    )?;
    assert_eq!(bounded.forensics.communications.len(), 1);
    assert_empty(&bounded.forensics.trailing_data);
    assert!(
        bounded
            .resource_limits
            .is_reached(ResourceLimit::ForensicRecords)
    );
    Ok(())
}
