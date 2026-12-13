use super::support::*;
use l2_audit::NetworkAddress;
use l2_discovery::dns::{DnsDecoding, DnsSection, DnsValue};

fn other_mac_resp(id: u16, addr: [u8; 4]) -> FixRes<Vec<u8>> {
    let msg = dns_msg(id, 0x8180, &[std_q()?], &[a_ptr(addr)])?;
    // Unrelated Ethernet addresses with the reversed IP/UDP tuple
    udp4_macs(
        (RESOLVER, CLIENT),
        (DNS_PORT, CLIENT_PORT),
        &msg,
        (FIRST_MAC, [2, 0, 0, 0, 0, 9]),
    )
}

#[test]
fn matched_answer_use_client_class() -> TestResult {
    let rep = assess_frames([
        std_query(0x1234)?,
        other_mac_resp(0x1234, ANSWER)?,
        use_ip(CLIENT, ANSWER)?,
        use_ip(CLIENT, ANSWER)?,
        use_ip(OTHER_CLIENT, ANSWER)?,
        use_ip(OTHER_CLIENT, ANSWER)?,
    ])?;
    let f = &rep.forensics;
    assert_eq!((f.dns_observations.len(), f.dns_candidates_seen), (2, 2));
    assert_eq!((f.dns_messages_parsed, f.dns_matches.len()), (2, 1));
    let m = at(&f.dns_matches, 0)?;
    assert_eq!(
        (m.response_packet, m.query_packet, m.candidate_queries),
        (2, Some(1), 1)
    );
    assert_eq!(f.dns_address_uses.len(), 2);
    let u0 = at(&f.dns_address_uses, 0)?;
    assert_eq!(
        (
            u0.query_packet,
            u0.response_packet,
            u0.packet,
            u0.answer_record
        ),
        (1, 2, 3, 0)
    );
    assert_eq!(u0.address, NetworkAddress::Ipv4(ANSWER));
    assert!(u0.client_matches_requester);
    let u1 = at(&f.dns_address_uses, 1)?;
    assert_eq!((u1.packet, u1.client_matches_requester), (5, false));
    assert_evidence(&rep, &[1, 2, 3, 5]);
    Ok(())
}

#[test]
fn cname_duplicate_other_client_and_response_dst_uses() -> TestResult {
    let cname = run_exchange(
        14,
        &[
            cname_ptr("alias.example")?,
            cname_rec("alias.example", "address.example")?,
            a_rec("address.example", ANSWER)?,
        ],
        &[(CLIENT, ANSWER)],
    )?;
    assert_eq!(cname.forensics.dns_address_uses.len(), 1);
    let u = at(&cname.forensics.dns_address_uses, 0)?;
    assert_eq!(u.answer_record, 2);
    assert_eq!(u.address, NetworkAddress::Ipv4(ANSWER));
    assert!(u.client_matches_requester);

    let dup = run_exchange(15, &[a_ptr(ANSWER), a_ptr(ANSWER)], &[(CLIENT, ANSWER)])?;
    assert_eq!(dup.forensics.dns_address_uses.len(), 1);
    assert_eq!(at(&dup.forensics.dns_address_uses, 0)?.answer_record, 0);

    let other = run_exchange(
        16,
        &[a_ptr(ANSWER)],
        &[
            (OTHER_CLIENT, ANSWER),
            (OTHER_CLIENT, ANSWER),
            (CLIENT, ANSWER),
            (CLIENT, ANSWER),
        ],
    )?;
    assert_eq!(other.forensics.dns_address_uses.len(), 2);
    let u0 = at(&other.forensics.dns_address_uses, 0)?;
    let u1 = at(&other.forensics.dns_address_uses, 1)?;
    assert_eq!((u0.packet, u0.client_matches_requester), (3, false));
    assert_eq!((u1.packet, u1.client_matches_requester), (5, true));
    assert_evidence(&other, &[1, 2, 3, 5]);

    let resp_dst = assess_frames([
        std_query(17)?,
        other_mac_resp(17, CLIENT)?,
        use_ip(OTHER_CLIENT, CLIENT)?,
    ])?;
    assert_eq!(resp_dst.forensics.dns_address_uses.len(), 1);
    let u = at(&resp_dst.forensics.dns_address_uses, 0)?;
    assert_eq!(
        (u.response_packet, u.packet, u.client_matches_requester),
        (2, 3, false)
    );
    Ok(())
}

#[test]
fn ambiguous_cname_and_authority_additional_rules() -> TestResult {
    let v6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8];
    let cases = [
        vec![
            cname_ptr("first.example")?,
            cname_ptr("second.example")?,
            a_rec("first.example", ANSWER)?,
        ],
        vec![
            cname_ptr("alias.example")?,
            cname_rec("alias.example", "Host.Example")?,
            a_rec("alias.example", ANSWER)?,
        ],
        vec![
            cname_ptr("alias.example")?,
            a_ptr(ANSWER),
            a_rec("alias.example", ANSWER)?,
        ],
        vec![
            rec(q_ptr(), 2, 1, enc_name("alias.example")?),
            a_rec("alias.example", ANSWER)?,
        ],
        vec![
            cname_ptr("alias.example")?,
            aaaa_ptr(v6),
            a_rec("alias.example", ANSWER)?,
        ],
    ];
    for (idx, ans) in cases.into_iter().enumerate() {
        let rep = run_exchange(20 + u16::try_from(idx)?, &ans, &[(CLIENT, ANSWER)])?;
        assert!(rep.forensics.dns_address_uses.is_empty(), "case {idx}");
    }

    let msg = dns_full(
        25,
        0x8180,
        &[std_q()?],
        &[],
        &[rec(q_ptr(), 2, 1, enc_name("ns.example")?)],
        &[a_ptr(ANSWER)],
    )?;
    let rep = assess_frames([
        std_query(25)?,
        udp4((RESOLVER, CLIENT), (DNS_PORT, CLIENT_PORT), &msg)?,
        use_ip(CLIENT, ANSWER)?,
    ])?;
    assert_eq!(at(&rep.forensics.dns_matches, 0)?.query_packet, Some(1));
    assert!(rep.forensics.dns_address_uses.is_empty());
    let obs = at(&rep.forensics.dns_observations, 1)?;
    let DnsDecoding::Decoded { message } = &obs.decoding else {
        return Err("response did not decode".into());
    };
    assert_eq!(message.records.len(), 2);
    let (auth, add) = (at(&message.records, 0)?, at(&message.records, 1)?);
    assert_eq!(auth.section, DnsSection::Authority);
    assert!(matches!(&auth.value, DnsValue::Name(_)));
    assert_eq!(add.section, DnsSection::Additional);
    assert_eq!(add.value, DnsValue::Address(NetworkAddress::Ipv4(ANSWER)));
    for r in &message.records {
        assert!(
            r.rdata
                .offset
                .checked_add(r.rdata.length)
                .ok_or("overflow")?
                <= obs.payload_length
        );
    }
    Ok(())
}

#[test]
fn mismatched_owner_unusable_and_ipv6_uses() -> TestResult {
    let v6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8];
    let (first, second) = (std_q()?, q("Other.Example", 1, 1)?);
    let owner_cases = [
        (
            vec![first.clone()],
            vec![a_rec("Different.Example", ANSWER)?],
        ),
        (vec![first.clone()], vec![aaaa_ptr(v6)]),
        (vec![q("Host.Example", 1, 3)?], vec![a_ptr(ANSWER)]),
        (
            vec![first, second],
            vec![a_ptr(ANSWER), a_rec("Other.Example", [198, 51, 100, 8])?],
        ),
    ];
    for (idx, (qs, ans)) in owner_cases.into_iter().enumerate() {
        let id = 26 + u16::try_from(idx)?;
        let rep = assess_frames([
            q_frame(id, &qs)?,
            r_frame(id, 0x8180, &qs, &ans)?,
            use_ip(CLIENT, ANSWER)?,
        ])?;
        assert_eq!(at(&rep.forensics.dns_matches, 0)?.query_packet, Some(1));
        assert!(rep.forensics.dns_address_uses.is_empty());
    }

    for (idx, (label, flags, add)) in [
        ("truncated", 0x8380, Vec::new()),
        ("rcode", 0x8183, Vec::new()),
        ("extended", 0x8180, vec![opt_rec(1)]),
    ]
    .into_iter()
    .enumerate()
    {
        let id = 30 + u16::try_from(idx)?;
        let msg = dns_full(id, flags, &[std_q()?], &[a_ptr(ANSWER)], &[], &add)?;
        let rep = assess_frames([
            std_query(id)?,
            udp4((RESOLVER, CLIENT), (DNS_PORT, CLIENT_PORT), &msg)?,
            use_ip(CLIENT, ANSWER)?,
        ])?;
        assert_eq!(
            at(&rep.forensics.dns_matches, 0)?.query_packet,
            Some(1),
            "{label}"
        );
        assert!(rep.forensics.dns_address_uses.is_empty(), "{label}");
        let DnsDecoding::Decoded { message } = &at(&rep.forensics.dns_observations, 1)?.decoding
        else {
            return Err(format!("{label} response did not decode").into());
        };
        if label == "extended" {
            assert_eq!(message.response_code(), 16);
        }
    }

    let c6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let r6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 53];
    let a6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let q6 = q("Host.Example", 28, 1)?;
    let q_msg = dns_msg(61, 0x0100, std::slice::from_ref(&q6), &[])?;
    let a_msg = dns_msg(61, 0x8180, &[q6], &[aaaa_ptr(a6)])?;
    let v6_rep = assess_frames([
        udp6((c6, r6), (CLIENT_PORT, DNS_PORT), &q_msg)?,
        udp6((r6, c6), (DNS_PORT, CLIENT_PORT), &a_msg)?,
        udp6((c6, a6), (40000, 443), &[])?,
    ])?;
    assert_eq!(v6_rep.forensics.dns_address_uses.len(), 1);
    let u = at(&v6_rep.forensics.dns_address_uses, 0)?;
    assert_eq!(u.address, NetworkAddress::Ipv6(a6));
    assert!(u.client_matches_requester);
    Ok(())
}
