pub(super) use super::super::support::{
    CLIENT_MAC, FIRST_MAC, SECOND_MAC, TestResult, assert_empty, assert_evidence, assert_limited,
    assess, assess_frames, assess_limit_frames, cap, tagged,
};
use super::super::support::{cap_meta, ethernet};
use l2_audit::Report;
use l2_capture::{CapturedFrame, FcsStatus};

pub(super) const CLIENT: [u8; 4] = [192, 0, 2, 10];
pub(super) const OTHER_CLIENT: [u8; 4] = [192, 0, 2, 11];
pub(super) const RESOLVER: [u8; 4] = [192, 0, 2, 53];
pub(super) const ANSWER: [u8; 4] = [198, 51, 100, 7];
pub(super) const CLIENT_PORT: u16 = 53000;
pub(super) const DNS_PORT: u16 = 53;
pub(super) type FixRes<T> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn at<T>(values: &[T], index: usize) -> Result<&T, &'static str> {
    values.get(index).ok_or("expected test item is missing")
}

#[derive(Clone)]
pub(super) struct Question {
    name: Vec<u8>,
    qtype: u16,
    qclass: u16,
}

pub(super) struct Record {
    owner: Vec<u8>,
    rr_type: u16,
    class: u16,
    ttl: u32,
    data: Vec<u8>,
}

pub(super) fn enc_name(name: &str) -> FixRes<Vec<u8>> {
    // Keep the original label bytes so case-preservation is testable
    let mut wire = Vec::new();
    for label in name.split('.') {
        let len = u8::try_from(label.len())?;
        assert!(!label.is_empty() && len <= 63);
        wire.push(len);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    Ok(wire)
}

pub(super) fn q(name: &str, qtype: u16, qclass: u16) -> FixRes<Question> {
    Ok(Question {
        name: enc_name(name)?,
        qtype,
        qclass,
    })
}

pub(super) fn std_q() -> FixRes<Question> {
    q("Host.Example", 1, 1)
}

pub(super) fn q_ptr() -> Vec<u8> {
    // The first question name begins at message offset twelve
    vec![0xc0, 0x0c]
}

pub(super) const fn rec(owner: Vec<u8>, rr_type: u16, class: u16, data: Vec<u8>) -> Record {
    Record {
        owner,
        rr_type,
        class,
        ttl: 60,
        data,
    }
}

pub(super) fn a_ptr(addr: [u8; 4]) -> Record {
    rec(q_ptr(), 1, 1, addr.to_vec())
}

pub(super) fn a_rec(owner: &str, addr: [u8; 4]) -> FixRes<Record> {
    Ok(rec(enc_name(owner)?, 1, 1, addr.to_vec()))
}

pub(super) fn aaaa_ptr(addr: [u8; 16]) -> Record {
    rec(q_ptr(), 28, 1, addr.to_vec())
}

pub(super) fn cname_ptr(target: &str) -> FixRes<Record> {
    Ok(rec(q_ptr(), 5, 1, enc_name(target)?))
}

pub(super) fn cname_rec(owner: &str, target: &str) -> FixRes<Record> {
    Ok(rec(enc_name(owner)?, 5, 1, enc_name(target)?))
}

pub(super) fn opt_rec(ext_rcode: u8) -> Record {
    // The high response-code byte is stored in the OPT TTL prefix
    Record {
        owner: vec![0],
        rr_type: 41,
        class: 1232,
        ttl: u32::from(ext_rcode) << 24,
        data: Vec::new(),
    }
}

pub(super) fn dns_full(
    id: u16,
    flags: u16,
    qs: &[Question],
    ans: &[Record],
    auth: &[Record],
    add: &[Record],
) -> FixRes<Vec<u8>> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&flags.to_be_bytes());
    for count in [qs.len(), ans.len(), auth.len(), add.len()] {
        m.extend_from_slice(&u16::try_from(count)?.to_be_bytes());
    }
    for item in qs {
        m.extend_from_slice(&item.name);
        m.extend_from_slice(&item.qtype.to_be_bytes());
        m.extend_from_slice(&item.qclass.to_be_bytes());
    }
    for r in ans.iter().chain(auth).chain(add) {
        m.extend_from_slice(&r.owner);
        m.extend_from_slice(&r.rr_type.to_be_bytes());
        m.extend_from_slice(&r.class.to_be_bytes());
        m.extend_from_slice(&r.ttl.to_be_bytes());
        m.extend_from_slice(&u16::try_from(r.data.len())?.to_be_bytes());
        m.extend_from_slice(&r.data);
    }
    Ok(m)
}

pub(super) fn dns_msg(id: u16, flags: u16, qs: &[Question], ans: &[Record]) -> FixRes<Vec<u8>> {
    dns_full(id, flags, qs, ans, &[], &[])
}

fn udp_seg(ports: (u16, u16), payload: &[u8]) -> FixRes<Vec<u8>> {
    let len = 8 + payload.len();
    let mut u = Vec::with_capacity(len);
    u.extend_from_slice(&ports.0.to_be_bytes());
    u.extend_from_slice(&ports.1.to_be_bytes());
    u.extend_from_slice(&u16::try_from(len)?.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    Ok(u)
}

pub(super) fn udp4_macs(
    ips: ([u8; 4], [u8; 4]),
    ports: (u16, u16),
    payload: &[u8],
    macs: ([u8; 6], [u8; 6]),
) -> FixRes<Vec<u8>> {
    let udp = udp_seg(ports, payload)?;
    let [hi, lo] = u16::try_from(20 + udp.len())?.to_be_bytes();
    let mut ip = vec![0x45, 0, hi, lo, 0, 1, 0, 0, 64, 17, 0, 0];
    ip.extend_from_slice(&ips.0);
    ip.extend_from_slice(&ips.1);
    ip.extend_from_slice(&udp);
    Ok(ethernet(macs.0, macs.1, 0x0800, &ip))
}

pub(super) fn udp4(ips: ([u8; 4], [u8; 4]), ports: (u16, u16), payload: &[u8]) -> FixRes<Vec<u8>> {
    udp4_macs(ips, ports, payload, (CLIENT_MAC, SECOND_MAC))
}

pub(super) fn tcp4(payload: &[u8]) -> FixRes<Vec<u8>> {
    // A single TCP segment is only a boundary check, not a reassembled DNS message
    let [hi, lo] = u16::try_from(40 + payload.len())?.to_be_bytes();
    let mut ip = vec![0x45, 0, hi, lo, 0, 1, 0, 0, 64, 6, 0, 0];
    ip.extend_from_slice(&CLIENT);
    ip.extend_from_slice(&RESOLVER);
    ip.extend_from_slice(&[
        0x01, 0xbb, 0, 53, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0x10, 0, 0, 0, 0, 0,
    ]);
    ip.extend_from_slice(payload);
    Ok(ethernet(CLIENT_MAC, SECOND_MAC, 0x0800, &ip))
}

pub(super) fn udp6(
    ips: ([u8; 16], [u8; 16]),
    ports: (u16, u16),
    payload: &[u8],
) -> FixRes<Vec<u8>> {
    let udp = udp_seg(ports, payload)?;
    let [hi, lo] = u16::try_from(udp.len())?.to_be_bytes();
    let mut ip = vec![0x60, 0, 0, 0, hi, lo, 17, 64];
    ip.extend_from_slice(&ips.0);
    ip.extend_from_slice(&ips.1);
    ip.extend_from_slice(&udp);
    Ok(ethernet(CLIENT_MAC, SECOND_MAC, 0x86dd, &ip))
}

pub(super) fn cap_in(bytes: Vec<u8>, section: u32, index: u32) -> FixRes<CapturedFrame> {
    cap_meta(bytes, (section, index), None, FcsStatus::Unknown)
}

pub(super) fn use_ip(src: [u8; 4], dst: [u8; 4]) -> FixRes<Vec<u8>> {
    udp4((src, dst), (40000, 443), &[])
}

pub(super) fn q_frame(id: u16, qs: &[Question]) -> FixRes<Vec<u8>> {
    udp4(
        (CLIENT, RESOLVER),
        (CLIENT_PORT, DNS_PORT),
        &dns_msg(id, 0x0100, qs, &[])?,
    )
}

pub(super) fn r_frame(id: u16, flags: u16, qs: &[Question], ans: &[Record]) -> FixRes<Vec<u8>> {
    udp4(
        (RESOLVER, CLIENT),
        (DNS_PORT, CLIENT_PORT),
        &dns_msg(id, flags, qs, ans)?,
    )
}

pub(super) fn std_query(id: u16) -> FixRes<Vec<u8>> {
    q_frame(id, &[std_q()?])
}

pub(super) fn std_resp(id: u16, ans: &[Record]) -> FixRes<Vec<u8>> {
    r_frame(id, 0x8180, &[std_q()?], ans)
}

pub(super) fn std_ans(id: u16) -> FixRes<Vec<u8>> {
    std_resp(id, &[a_ptr(ANSWER)])
}

pub(super) fn run_exchange(id: u16, ans: &[Record], uses: &[([u8; 4], [u8; 4])]) -> FixRes<Report> {
    let mut frames = vec![std_query(id)?, std_resp(id, ans)?];
    for &(src, dst) in uses {
        frames.push(use_ip(src, dst)?);
    }
    assess_frames(frames)
}
