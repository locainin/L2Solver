use super::support::*;
use l2_discovery::dns::DnsDecoding;

fn qtype_ptr_msg(id: u16, flags: u16, compressed: bool) -> Vec<u8> {
    let mut m = Vec::with_capacity(26);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&flags.to_be_bytes());
    // The first question's QTYPE bytes accidentally resemble a length-prefixed name
    m.extend_from_slice(&[0, 2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1]);
    m.extend_from_slice(if compressed {
        &[0xc0, 0x0f][..]
    } else {
        &[1, 0, 0][..]
    });
    m.extend_from_slice(&[1, 0, 0, 1]);
    m
}

#[test]
fn query_order_and_compression_pointers() -> TestResult {
    let req = [q("Host.Example", 1, 1)?, q("Mail.Example", 28, 1)?];
    let cased = [q("host.example", 1, 1)?, q("MAIL.example", 28, 1)?];
    let rev = [at(&cased, 1)?.clone(), at(&cased, 0)?.clone()];
    let rep = assess_frames([
        q_frame(9, &req)?,
        r_frame(9, 0x8180, &cased, &[])?,
        q_frame(10, &req)?,
        r_frame(10, 0x8180, &rev, &[])?,
    ])?;
    assert_eq!(rep.forensics.dns_matches.len(), 2);
    let (m0, m1) = (
        at(&rep.forensics.dns_matches, 0)?,
        at(&rep.forensics.dns_matches, 1)?,
    );
    assert_eq!((m0.query_packet, m0.candidate_queries), (Some(1), 1));
    assert_eq!((m1.query_packet, m1.candidate_queries), (None, 0));

    for (id, bad_q) in [(51, true), (52, false)] {
        let rep = assess_frames([
            udp4(
                (CLIENT, RESOLVER),
                (CLIENT_PORT, DNS_PORT),
                &qtype_ptr_msg(id, 0x0100, bad_q),
            )?,
            udp4(
                (RESOLVER, CLIENT),
                (DNS_PORT, CLIENT_PORT),
                &qtype_ptr_msg(id, 0x8180, !bad_q),
            )?,
        ])?;
        assert_eq!(rep.forensics.dns_messages_parsed, 1);
        assert!(rep.forensics.dns_address_uses.is_empty());
        assert!(matches!(
            &at(&rep.forensics.dns_observations, usize::from(!bad_q))?.decoding,
            DnsDecoding::Unresolved { .. }
        ));
        if bad_q {
            let m = at(&rep.forensics.dns_matches, 0)?;
            assert_eq!((m.query_packet, m.candidate_queries), (None, 0));
        } else {
            assert!(rep.forensics.dns_matches.is_empty());
        }
    }
    Ok(())
}

#[test]
fn response_matching_tuple_id_question_and_port() -> TestResult {
    let base = std_q()?;
    // Verify positive baseline matches before checking every single-field mismatch
    let matched_msg = dns_msg(7, 0x8180, std::slice::from_ref(&base), &[a_ptr(ANSWER)])?;
    let matched_rep = assess_frames([
        std_query(7)?,
        udp4((RESOLVER, CLIENT), (DNS_PORT, CLIENT_PORT), &matched_msg)?,
    ])?;
    assert_eq!(
        at(&matched_rep.forensics.dns_matches, 0)?.query_packet,
        Some(1)
    );

    for (label, ips, dport, id, quest) in [
        ("id", (RESOLVER, CLIENT), CLIENT_PORT, 8, base.clone()),
        (
            "source",
            ([192, 0, 2, 54], CLIENT),
            CLIENT_PORT,
            7,
            base.clone(),
        ),
        (
            "destination",
            (RESOLVER, [192, 0, 2, 12]),
            CLIENT_PORT,
            7,
            base.clone(),
        ),
        ("client port", (RESOLVER, CLIENT), 53001, 7, base),
        (
            "name",
            (RESOLVER, CLIENT),
            CLIENT_PORT,
            7,
            q("other.example", 1, 1)?,
        ),
        (
            "type",
            (RESOLVER, CLIENT),
            CLIENT_PORT,
            7,
            q("Host.Example", 28, 1)?,
        ),
        (
            "class",
            (RESOLVER, CLIENT),
            CLIENT_PORT,
            7,
            q("Host.Example", 1, 3)?,
        ),
    ] {
        let msg = dns_msg(id, 0x8180, &[quest], &[a_ptr(ANSWER)])?;
        let rep = assess_frames([std_query(7)?, udp4(ips, (DNS_PORT, dport), &msg)?])?;
        let m = at(&rep.forensics.dns_matches, 0)?;
        assert_eq!(
            (m.query_packet, m.candidate_queries),
            (None, 0),
            "unexpected {label} match"
        );
        assert!(rep.forensics.dns_address_uses.is_empty());
    }

    let req_msg = dns_msg(7, 0x0100, &[std_q()?], &[])?;
    let ans_msg = dns_msg(7, 0x8180, &[std_q()?], &[a_ptr(ANSWER)])?;
    let report = assess_frames([
        udp4((CLIENT, RESOLVER), (DNS_PORT, DNS_PORT), &req_msg)?,
        udp4((RESOLVER, CLIENT), (DNS_PORT + 1, DNS_PORT), &ans_msg)?,
    ])?;
    assert_eq!(
        (
            report.forensics.dns_candidates_seen,
            report.forensics.dns_matches.len()
        ),
        (2, 1)
    );
    let m = at(&report.forensics.dns_matches, 0)?;
    assert_eq!((m.query_packet, m.candidate_queries), (None, 0));
    assert!(report.forensics.dns_address_uses.is_empty());
    Ok(())
}

#[test]
fn scope_duplicates_nonstandard_and_later_use() -> TestResult {
    let (req, rep) = (std_query(12)?, std_resp(12, &[])?);
    for r in [
        assess([cap_in(req.clone(), 0, 1)?, cap_in(rep.clone(), 0, 2)?])?,
        assess([cap_in(req.clone(), 1, 0)?, cap_in(rep.clone(), 0, 0)?])?,
        assess_frames([tagged(&req, 10)?, tagged(&rep, 20)?])?,
    ] {
        assert_eq!(r.forensics.dns_matches.len(), 1);
        let m = at(&r.forensics.dns_matches, 0)?;
        assert_eq!((m.query_packet, m.candidate_queries), (None, 0));
    }

    let (req, rep) = (std_query(13)?, std_resp(13, &[])?);
    let amb = assess_frames([req.clone(), req.clone(), rep.clone(), rep.clone()])?;
    assert_eq!(amb.forensics.dns_matches.len(), 2);
    assert!(
        amb.forensics
            .dns_matches
            .iter()
            .all(|e| e.query_packet.is_none() && e.candidate_queries == 2)
    );

    let uniq = assess_frames([req, rep.clone(), rep])?;
    assert_eq!(uniq.forensics.dns_matches.len(), 2);
    let (m0, m1) = (
        at(&uniq.forensics.dns_matches, 0)?,
        at(&uniq.forensics.dns_matches, 1)?,
    );
    assert_eq!((m0.query_packet, m0.candidate_queries), (Some(1), 1));
    assert_eq!((m1.query_packet, m1.candidate_queries), (None, 0));

    let q0 = std_q()?;
    let ignored = assess_frames([
        q_frame(40, std::slice::from_ref(&q0))?,
        r_frame(40, 0x8980, std::slice::from_ref(&q0), &[])?,
        r_frame(40, 0x0180, &[q0], &[])?,
        r_frame(41, 0x8180, &[], &[])?,
    ])?;
    assert!(ignored.forensics.dns_matches.is_empty());

    let later = assess([
        cap(std_query(29)?, 0)?,
        cap(use_ip(CLIENT, ANSWER)?, 0)?,
        cap(std_ans(29)?, 0)?,
        cap_in(use_ip(CLIENT, ANSWER)?, 0, 1)?,
        cap(use_ip(CLIENT, ANSWER)?, 0)?,
    ])?;
    assert_eq!(later.forensics.dns_address_uses.len(), 1);
    let u = at(&later.forensics.dns_address_uses, 0)?;
    assert_eq!((u.response_packet, u.packet), (3, 5));
    Ok(())
}
