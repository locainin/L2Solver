use super::support::*;
use l2_audit::NetworkAddress;
use l2_discovery::dns::{DnsDecoding, DnsSection, DnsValue};

#[test]
fn dns_observations_offsets_decoded_ranges() -> TestResult {
    let q_len = dns_msg(7, 0x0100, &[std_q()?], &[])?.len();
    let r_len = dns_msg(7, 0x8180, &[std_q()?], &[a_ptr(ANSWER)])?.len();
    let rep = assess_frames([std_query(7)?, std_ans(7)?])?;
    let f = &rep.forensics;
    assert_eq!(f.dns_observations.len(), 2);
    for obs in &f.dns_observations {
        assert_eq!(obs.payload_offset, 42);
        let ev = rep
            .evidence_refs
            .iter()
            .find(|r| r.sequence == obs.packet)
            .ok_or("missing DNS evidence")?;
        assert!(
            obs.payload_offset
                .checked_add(obs.payload_length)
                .ok_or("overflow")?
                <= ev.captured_len
        );
        assert!(matches!(&obs.decoding, DnsDecoding::Decoded { .. }));
    }
    let (qo, ro) = (at(&f.dns_observations, 0)?, at(&f.dns_observations, 1)?);
    assert_eq!((qo.payload_length, ro.payload_length), (q_len, r_len));
    let DnsDecoding::Decoded { message: qm } = &qo.decoding else {
        return Err("query did not decode".into());
    };
    let dq = at(&qm.questions, 0)?;
    assert_eq!(dq.name.wire(), enc_name("Host.Example")?);
    assert_eq!(dq.name.canonical(), enc_name("host.example")?);

    let DnsDecoding::Decoded { message: rm } = &ro.decoding else {
        return Err("response did not decode".into());
    };
    assert_eq!(rm.records.len(), 1);
    let r = at(&rm.records, 0)?;
    assert_eq!((r.section, r.rdata.length), (DnsSection::Answer, 4));
    assert!(
        r.rdata
            .offset
            .checked_add(r.rdata.length)
            .ok_or("overflow")?
            <= r_len
    );
    assert_eq!(r.value, DnsValue::Address(NetworkAddress::Ipv4(ANSWER)));
    Ok(())
}

#[test]
fn malformed_candidates_and_trailing_ip_bytes() -> TestResult {
    let mut bad = dns_msg(50, 0x0100, &[std_q()?], &[])?;
    // A self-pointer must fail parsing instead of becoming a pending query
    bad.get_mut(12..14)
        .ok_or("short DNS")?
        .copy_from_slice(&[0xc0, 0x0c]);
    let rep = assess_frames([
        udp4((CLIENT, RESOLVER), (CLIENT_PORT, DNS_PORT), &bad)?,
        std_ans(50)?,
    ])?;
    let f = &rep.forensics;
    assert_eq!(
        (
            f.dns_candidates_seen,
            f.dns_messages_parsed,
            f.dns_observations.len()
        ),
        (2, 1, 2)
    );
    assert!(matches!(
        &at(&f.dns_observations, 0)?.decoding,
        DnsDecoding::Unresolved { .. }
    ));
    assert!(matches!(
        &at(&f.dns_observations, 1)?.decoding,
        DnsDecoding::Decoded { .. }
    ));
    assert_eq!(at(&f.dns_matches, 0)?.query_packet, None);
    assert!(f.dns_address_uses.is_empty() && !rep.collection_complete());

    let msg = dns_msg(60, 0x0100, &[std_q()?], &[])?;
    let mut frag = udp4((CLIENT, RESOLVER), (CLIENT_PORT, DNS_PORT), &msg)?;
    frag.get_mut(20..22)
        .ok_or("short IPv4")?
        .copy_from_slice(&0x2000_u16.to_be_bytes());
    let mut bad_udp = udp4((CLIENT, RESOLVER), (CLIENT_PORT, DNS_PORT), &msg)?;
    bad_udp
        .get_mut(38..40)
        .ok_or("short UDP")?
        .copy_from_slice(&u16::MAX.to_be_bytes());
    let non_cand = assess_frames([
        frag,
        bad_udp,
        udp4((CLIENT, [224, 0, 0, 251]), (CLIENT_PORT, 5353), &msg)?,
        tcp4(&msg)?,
    ])?;
    assert_eq!(non_cand.forensics.dns_candidates_seen, 0);
    assert!(non_cand.forensics.dns_observations.is_empty());

    let trail_msg = dns_msg(62, 0x0100, &[std_q()?], &[])?;
    let mut frame = udp4((CLIENT, RESOLVER), (CLIENT_PORT, DNS_PORT), &trail_msg)?;
    frame.extend_from_slice(&[0xa5, 0x5a, 0x01, 0xfe]);
    let ip_len = u16::try_from(frame.len() - 14)?;
    frame
        .get_mut(16..18)
        .ok_or("short IPv4")?
        .copy_from_slice(&ip_len.to_be_bytes());
    let trailing = assess_frames([frame])?;
    assert_eq!(trailing.forensics.dns_observations.len(), 1);
    let obs = at(&trailing.forensics.dns_observations, 0)?;
    assert_eq!(
        (obs.payload_offset, obs.payload_length),
        (42, trail_msg.len())
    );
    assert!(matches!(&obs.decoding, DnsDecoding::Decoded { .. }));
    Ok(())
}
