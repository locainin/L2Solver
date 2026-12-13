use super::{TestResult, collect_relationships, ingest_frames, temp_store};
use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use std::{error::Error, net::IpAddr};

const REQUESTER: [u8; 4] = [192, 0, 2, 128];
const DNS_SERVER: [u8; 4] = [192, 0, 2, 53];
const LOWER_ANSWER: [u8; 4] = [192, 0, 2, 10];
const HIGHER_ANSWER: [u8; 4] = [192, 0, 2, 200];

fn ipv4_packet(
    src: [u8; 4],
    dst: [u8; 4],
    protocol: u8,
    payload: &[u8],
    vlan: Option<u16>,
) -> Result<CapturedFrame, Box<dyn Error>> {
    let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    if let Some(vid) = vlan {
        bytes.extend_from_slice(&0x8100_u16.to_be_bytes());
        bytes.extend_from_slice(&vid.to_be_bytes());
    }
    bytes.extend_from_slice(&[0x08, 0x00, 0x45, 0]);
    bytes.extend_from_slice(&u16::try_from(20 + payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&[0, 1, 0, 0, 64, protocol, 0, 0]);
    bytes.extend_from_slice(&src);
    bytes.extend_from_slice(&dst);
    bytes.extend_from_slice(payload);
    let meta = CaptureMetadata::unknown(
        InterfaceId {
            section: 0,
            index: 0,
        },
        u32::try_from(bytes.len())?,
    );
    Ok(CapturedFrame::new(bytes, meta)?)
}

fn dns_packet(
    response: bool,
    requester: [u8; 4],
    server: [u8; 4],
    answers: &[[u8; 4]],
    vlan: Option<u16>,
) -> Result<CapturedFrame, Box<dyn Error>> {
    let mut msg = vec![0, 7];
    msg.extend_from_slice(&(if response { 0x8180_u16 } else { 0x0100 }).to_be_bytes());
    msg.extend_from_slice(&[0, 1]);
    msg.extend_from_slice(&u16::try_from(if response { answers.len() } else { 0 })?.to_be_bytes());
    msg.extend_from_slice(&[0, 0, 0, 0]);
    msg.extend_from_slice(b"\x01x\x07invalid\0\0\x01\0\x01");
    if response {
        for addr in answers {
            msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
            msg.extend_from_slice(addr);
        }
    }
    let (src, dst, sp, dp) = if response {
        (server, requester, 53_u16, 44_000_u16)
    } else {
        (requester, server, 44_000, 53)
    };
    let mut udp = Vec::new();
    udp.extend_from_slice(&sp.to_be_bytes());
    udp.extend_from_slice(&dp.to_be_bytes());
    udp.extend_from_slice(&u16::try_from(8 + msg.len())?.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(&msg);
    ipv4_packet(src, dst, 17, &udp, vlan)
}

fn tcp_packet(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    vlan: Option<u16>,
) -> Result<CapturedFrame, Box<dyn Error>> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&sp.to_be_bytes());
    seg.extend_from_slice(&dp.to_be_bytes());
    seg.extend_from_slice(&[0; 8]);
    seg.extend_from_slice(&[0x50, 0x18, 0, 0, 0, 0, 0, 0]);
    ipv4_packet(src, dst, 6, &seg, vlan)
}

#[test]
fn relationships_both_endpoint_requester_fanout() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let mut packets = vec![
        dns_packet(
            false,
            REQUESTER,
            DNS_SERVER,
            &[LOWER_ANSWER, HIGHER_ANSWER],
            None,
        )?,
        dns_packet(
            true,
            REQUESTER,
            DNS_SERVER,
            &[LOWER_ANSWER, HIGHER_ANSWER],
            None,
        )?,
    ];
    for offset in 0..128_u8 {
        packets.push(tcp_packet(
            REQUESTER,
            [198, 51, 100, offset.saturating_add(1)],
            50_000,
            443,
            None,
        )?);
    }
    packets.push(tcp_packet(REQUESTER, LOWER_ANSWER, 50_000, 443, None)?);
    packets.push(tcp_packet(REQUESTER, HIGHER_ANSWER, 50_000, 443, None)?);
    let source = ingest_frames(&mut store, "endpoint-orders", &packets)?;

    let all = collect_relationships(&store, None)?;
    let (first, second) = (
        all.first().ok_or("first missing")?,
        all.get(1).ok_or("second missing")?,
    );
    assert_eq!(all.len(), 2);
    assert_eq!(
        (
            first.answer_address,
            first.destination_packet,
            first.source_id.as_str()
        ),
        (IpAddr::from(LOWER_ANSWER), 131, source.source_id.as_str())
    );
    assert_eq!(
        (
            second.answer_address,
            second.destination_packet,
            second.source_id.as_str()
        ),
        (IpAddr::from(HIGHER_ANSWER), 132, source.source_id.as_str())
    );
    let limited = collect_relationships(&store, Some(1))?;
    assert_eq!(limited.len(), 1);
    assert_eq!(
        limited.first().map(|e| e.answer_address),
        Some(first.answer_address)
    );
    assert!(collect_relationships(&store, Some(0))?.is_empty());
    Ok(())
}

#[test]
fn relationships_scope_direction_and_self_address_rules() -> TestResult {
    // Never cross sources or VLAN scopes
    let (_tmp, mut store) = temp_store()?;
    ingest_frames(
        &mut store,
        "dns-only",
        &[
            dns_packet(false, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], None)?,
            dns_packet(true, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], None)?,
        ],
    )?;
    ingest_frames(
        &mut store,
        "flow-only",
        &[tcp_packet(REQUESTER, HIGHER_ANSWER, 50_000, 443, None)?],
    )?;
    assert!(collect_relationships(&store, None)?.is_empty());
    ingest_frames(
        &mut store,
        "different-scopes",
        &[
            dns_packet(false, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], Some(7))?,
            dns_packet(true, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], Some(7))?,
            tcp_packet(REQUESTER, HIGHER_ANSWER, 50_000, 443, Some(8))?,
        ],
    )?;
    assert!(collect_relationships(&store, None)?.is_empty());

    // Self-address keeps earliest witness; reverse-only after answer yields none; matching after opposite matches
    let cases = [
        (
            "same-address",
            vec![
                dns_packet(false, REQUESTER, DNS_SERVER, &[REQUESTER], None)?,
                dns_packet(true, REQUESTER, DNS_SERVER, &[REQUESTER], None)?,
                tcp_packet(REQUESTER, REQUESTER, 50_000, 443, None)?,
                tcp_packet(REQUESTER, REQUESTER, 443, 50_000, None)?,
            ],
            Some((IpAddr::from(REQUESTER), 3_u32)),
        ),
        (
            "reverse-only-after-answer",
            vec![
                tcp_packet(REQUESTER, HIGHER_ANSWER, 50_000, 443, None)?,
                dns_packet(false, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], None)?,
                dns_packet(true, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], None)?,
                tcp_packet(HIGHER_ANSWER, REQUESTER, 443, 50_000, None)?,
            ],
            None,
        ),
        (
            "matching-after-opposite",
            vec![
                tcp_packet(REQUESTER, HIGHER_ANSWER, 50_000, 443, None)?,
                dns_packet(false, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], None)?,
                dns_packet(true, REQUESTER, DNS_SERVER, &[HIGHER_ANSWER], None)?,
                tcp_packet(HIGHER_ANSWER, REQUESTER, 443, 50_000, None)?,
                tcp_packet(REQUESTER, HIGHER_ANSWER, 50_000, 443, None)?,
            ],
            Some((IpAddr::from(HIGHER_ANSWER), 5)),
        ),
    ];
    for (name, packets, expected) in cases {
        let (_t, mut s) = temp_store()?;
        ingest_frames(&mut s, name, &packets)?;
        let found = collect_relationships(&s, None)?;
        match expected {
            None => assert!(found.is_empty(), "{name}"),
            Some((addr, pkt)) => {
                assert_eq!(found.len(), 1, "{name}");
                let rel = found.first().ok_or("relationship missing")?;
                assert_eq!((rel.answer_address, rel.destination_packet), (addr, pkt));
            }
        }
    }
    Ok(())
}
