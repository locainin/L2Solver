use super::support::{cooked, fragment, tcp};
use super::{TestResult, run_frames, udp_frag_hdr};
use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use l2_workbench::reconstruction::Reconstructor;

fn ipv6_fragment(flags: u16, body: &[u8]) -> TestResult<CapturedFrame> {
    let mut frame = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0,
    ];
    frame.extend_from_slice(&u16::try_from(8 + body.len())?.to_be_bytes());
    frame.extend_from_slice(&[
        44, 64, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x20, 1, 0x0d, 0xb8, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 17, 0,
    ]);
    frame.extend_from_slice(&flags.to_be_bytes());
    frame.extend_from_slice(&42_u32.to_be_bytes());
    frame.extend_from_slice(body);
    let meta = CaptureMetadata::unknown(
        InterfaceId {
            section: 0,
            index: 0,
        },
        u32::try_from(frame.len())?,
    );
    Ok(CapturedFrame::new(frame, meta)?)
}

#[test]
fn cooked_tcp_preserves_offsets_and_capture_local_scopes() -> TestResult {
    let mut engine = Reconstructor::new();
    let (first, other) = (
        InterfaceId {
            section: 2,
            index: 7,
        },
        InterfaceId {
            section: 2,
            index: 8,
        },
    );
    let cases = [
        (1, 113, first, 0, None, b"sll1".as_slice()),
        (2, 276, first, 37, Some(37), b"sll2"),
        (3, 276, first, 38, Some(38), b"other"),
        (4, 276, other, 37, Some(37), b"interface"),
    ];
    for (num, ver, scope, ifindex, _, bytes) in cases {
        engine.observe(
            num,
            &cooked(tcp(false, 101, 0x18, bytes)?.bytes(), ver, scope, ifindex)?,
        )?;
    }
    let report = engine.finish()?;
    assert_eq!((report.unsupported_frames, report.sessions.len()), (0, 4));
    for (_, ver, scope, _, expected_if, expected) in cases {
        let s = report
            .sessions
            .iter()
            .find(|s| {
                s.scope.section == scope.section
                    && s.scope.interface == scope.index
                    && s.scope.cooked_ifindex == expected_if
            })
            .ok_or("missing scoped cooked session")?;
        assert!(s.scope.vlan_ids.is_empty() && s.scope.vlan_aux.is_none());
        let stream = s
            .directions
            .iter()
            .find(|d| !d.origins.is_empty())
            .ok_or("missing TCP stream")?;
        assert_eq!(stream.runs().first().map(|r| r.bytes), Some(expected));
        assert_eq!(
            stream
                .origins
                .first()
                .ok_or("missing TCP origin")?
                .frame_offset,
            if ver == 113 { 56 } else { 60 }
        );
    }
    Ok(())
}

#[test]
fn cooked_ipv6_fragments_reassemble_with_header_relative_ranges() -> TestResult {
    let iface = InterfaceId {
        section: 0,
        index: 0,
    };
    for (ver, hdr) in [(113, 16), (276, 20)] {
        let first = cooked(
            ipv6_fragment(1, &[0x9c, 0x40, 0x23, 0x45, 0, 14, 0, 0])?.bytes(),
            ver,
            iface,
            7,
        )?;
        let second = cooked(ipv6_fragment(8, b"abcdef")?.bytes(), ver, iface, 7)?;
        let report = run_frames(None, &[first, second.clone()])?;
        let msg = report.udp.first().ok_or("missing IPv6 UDP")?;
        let origin = msg.origins.first().ok_or("missing IPv6 origin")?;
        assert_eq!(
            (msg.bytes.as_slice(), origin.packet, origin.frame_offset),
            (b"abcdef".as_slice(), 2, hdr + 48)
        );
        assert_eq!(
            second
                .bytes()
                .get(origin.frame_offset..origin.frame_offset + origin.length),
            Some(msg.bytes.as_slice())
        );
    }
    Ok(())
}

#[test]
fn cooked_fragments_reassemble_udp_with_literal_source_offsets() -> TestResult {
    let iface = InterfaceId {
        section: 1,
        index: 3,
    };
    for (ver, hdr) in [(113, 16), (276, 20)] {
        let first = cooked(udp_frag_hdr()?.bytes(), ver, iface, 42)?;
        let second = cooked(fragment(1, b"abcdef")?.bytes(), ver, iface, 42)?;
        let report = run_frames(None, &[first, second.clone()])?;
        assert_eq!(report.unsupported_frames, 0);
        let msg = report.udp.first().ok_or("missing UDP message")?;
        let origin = msg.origins.first().ok_or("missing IPv4 origin")?;
        assert!(msg.fragment_candidate.is_some());
        assert_eq!(
            (
                msg.bytes.as_slice(),
                msg.origins.len(),
                origin.packet,
                origin.frame_offset
            ),
            (b"abcdef".as_slice(), 1, 2, hdr + 20)
        );
        assert_eq!(
            second
                .bytes()
                .get(origin.frame_offset..origin.frame_offset + origin.length),
            Some(msg.bytes.as_slice())
        );
        let dg = report.datagrams.first().ok_or("missing datagram")?;
        assert_eq!(
            dg.origins
                .iter()
                .map(|o| o.frame_offset)
                .collect::<Vec<_>>(),
            [hdr + 20, hdr + 20]
        );
    }
    Ok(())
}
