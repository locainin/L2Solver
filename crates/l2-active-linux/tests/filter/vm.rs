use std::{
    error::Error,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    time::Duration,
};

use l2_active::{
    Limits,
    dot1q::{ProviderQinQMonitor, QinQStack},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_onpath::MacAddress;
use rscap::filter::BpfInstruction;

use super::filter;
use crate::{
    ActiveAssessmentAcknowledgement,
    intent::{Intent, ListenKind},
};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) const LOCAL_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub(super) const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
pub(super) const PAE_GROUP_MAC: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 3];

pub(super) fn mac(bytes: [u8; 6]) -> TestResult<MacAddress> {
    Ok(MacAddress::new(bytes)?)
}

pub(super) fn test_limits(secs: u64, packets: u32, bytes: u64) -> TestResult<Limits> {
    Ok(Limits::new(Duration::from_secs(secs), packets, bytes)?)
}

pub(super) fn ack() -> TestResult<ActiveAssessmentAcknowledgement> {
    Ok(ActiveAssessmentAcknowledgement::new(true, true)?)
}

pub(super) fn test_canary_and_key() -> TestResult<(Canary, SessionKey)> {
    let source_agent = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source_agent,
        AgentId::new([0x33; 16])?,
    )?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let key = SessionKey::derive(&AgentKey::new(source_agent, &[0x55; 32])?, &identity)?;
    Ok((canary, key))
}

pub(super) fn bounded_program(intent: &Intent) -> TestResult<Vec<BpfInstruction>> {
    let program = filter::instructions(intent)?;
    assert_ne!(program.len(), 0);
    assert!(program.len() <= filter::MAX_INSTRUCTIONS);
    Ok(program)
}

pub(super) fn assert_admits(program: &[BpfInstruction], frame: &[u8]) -> TestResult {
    assert_ne!(eval_cbpf(program, frame)?, 0);
    Ok(())
}

pub(super) fn assert_rejects(program: &[BpfInstruction], frame: &[u8]) -> TestResult {
    assert_eq!(eval_cbpf(program, frame)?, 0);
    Ok(())
}

pub(super) fn eth_frame(
    destination: [u8; 6],
    source: [u8; 6],
    ether_type: u16,
    payload: &[u8],
    min_len: usize,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity((14 + payload.len()).max(min_len));
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(payload);
    if frame.len() < min_len {
        frame.resize(min_len, 0);
    }
    frame
}

pub(super) fn qinq_canary_frame(
    destination: [u8; 6],
    source: [u8; 6],
    tags: &[(u16, u16)],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(64);
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&source);
    for &(tpid, vlan) in tags {
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&vlan.to_be_bytes());
    }
    frame.extend_from_slice(&l2_canary::ETHER_TYPE.to_be_bytes());
    frame.resize(64, 0);
    frame
}

pub(super) fn toggled_byte(frame: &[u8], offset: usize) -> TestResult<Vec<u8>> {
    let mut altered = frame.to_vec();
    let byte = altered
        .get_mut(offset)
        .ok_or("test mutation offset is outside the frame")?;
    *byte ^= 1;
    Ok(altered)
}

pub(super) fn replaced_slice(frame: &[u8], offset: usize, bytes: &[u8]) -> TestResult<Vec<u8>> {
    let mut altered = frame.to_vec();
    altered
        .get_mut(offset..offset + bytes.len())
        .ok_or("test mutation slice is outside the frame")?
        .copy_from_slice(bytes);
    Ok(altered)
}

pub(super) fn replaced_byte(frame: &[u8], offset: usize, value: u8) -> TestResult<Vec<u8>> {
    replaced_slice(frame, offset, &[value])
}

pub(super) fn eapol_key_payload(acknowledgement: bool) -> TestResult<Vec<u8>> {
    let mut body = vec![0_u8; 95];
    *body.first_mut().ok_or("missing descriptor type")? = 2;
    let info = 2 | (1 << 3) | if acknowledgement { 1 << 7 } else { 1 << 8 };
    body.get_mut(1..3)
        .ok_or("missing key-information field")?
        .copy_from_slice(&u16::to_be_bytes(info));
    body.get_mut(3..5)
        .ok_or("missing key-length field")?
        .copy_from_slice(&16_u16.to_be_bytes());
    body.get_mut(5..13)
        .ok_or("missing replay-counter field")?
        .copy_from_slice(&7_u64.to_be_bytes());
    let mut output = vec![2, 3];
    output.extend_from_slice(&u16::try_from(body.len())?.to_be_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

pub(super) fn provider_qinq_program(
    receiver: MacAddress,
    canary: &Canary,
    stack: QinQStack,
    limits: Limits,
) -> TestResult<Vec<BpfInstruction>> {
    let monitor = ProviderQinQMonitor::new(receiver, canary, stack, limits);
    bounded_program(&Intent::provider_qinq_monitor(&monitor))
}

pub(super) fn intents() -> TestResult<[Intent; 8]> {
    let limits = test_limits(3, 256, 65_536)?;
    let local = mac(LOCAL_MAC)?;
    let transaction = NonZeroU32::new(0x1234_5678).ok_or("zero transaction")?;
    let arp = l2_active::ArpProbe::new(
        local,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        None,
        limits,
    )?;
    let dhcp = l2_active::dhcp::DhcpProbe::new(local, transaction, None, limits)?;
    let ndp = l2_active::NdpProbe::new(
        local,
        "fe80::1".parse::<Ipv6Addr>()?,
        64,
        "fe80::2".parse::<Ipv6Addr>()?,
        None,
        limits,
    )?;
    let dot1x = l2_active::dot1x::Dot1xProbe::new(local, limits)?;
    let pppoe = l2_active::pppoe::PppoeDiscoveryProbe::new(
        local,
        b"audit-service",
        [0x5a; 16],
        None,
        limits,
    )?;
    let mka = l2_active::mka::MkaPostureProbe::new(local, limits)?;
    Ok([
        Intent::arp(&arp)?,
        Intent::dhcp(&dhcp)?,
        Intent::ndp(&ndp)?,
        Intent::dot1x(&dot1x)?,
        Intent::listen(local, limits, ListenKind::Discovery),
        Intent::listen(local, limits, ListenKind::Stp),
        Intent::mka_posture(&mka, ack()?)?,
        Intent::pppoe_discovery(&pppoe)?,
    ])
}

fn load_int(frame: &[u8], offset: u32, width: usize) -> Option<u32> {
    let start = usize::try_from(offset).ok()?;
    let bytes = frame.get(start..start.checked_add(width)?)?;
    Some(
        bytes
            .iter()
            .fold(0_u32, |acc, &byte| (acc << 8) | u32::from(byte)),
    )
}

const fn load_spec(code: u16) -> Option<(usize, bool)> {
    match code {
        filter::LOAD_WORD => Some((4, false)),
        filter::LOAD_HALF => Some((2, false)),
        filter::LOAD_BYTE => Some((1, false)),
        filter::LOAD_WORD_INDEXED => Some((4, true)),
        filter::LOAD_HALF_INDEXED => Some((2, true)),
        filter::LOAD_BYTE_INDEXED => Some((1, true)),
        _ => None,
    }
}

enum LoadResult {
    NotLoad,
    OutOfBounds,
    Value(u32),
}

fn eval_load(frame: &[u8], code: u16, k: u32, index: u32) -> LoadResult {
    let Some((width, indexed)) = load_spec(code) else {
        return LoadResult::NotLoad;
    };
    // Simulate an inbound untagged Ethernet frame for kernel-provided metadata loads
    if !indexed
        && code == filter::LOAD_WORD
        && matches!(k, filter::VLAN_TAG_PRESENT | filter::PACKET_TYPE)
    {
        return LoadResult::Value(0);
    }
    let offset = if indexed {
        k.checked_add(index)
    } else {
        Some(k)
    };
    offset
        .and_then(|start| load_int(frame, start, width))
        .map_or(LoadResult::OutOfBounds, LoadResult::Value)
}

fn branch_offset(taken: bool, jt: u8, jf: u8) -> usize {
    usize::from(if taken { jt } else { jf })
}

fn eval_cbpf(program: &[BpfInstruction], frame: &[u8]) -> Result<u32, &'static str> {
    let mut pc = 0_usize;
    let mut acc = 0_u32;
    let mut index = 0_u32;
    while let Some(insn) = program.get(pc) {
        pc += 1;
        match eval_load(frame, insn.code, insn.k, index) {
            LoadResult::Value(value) => {
                acc = value;
                continue;
            }
            LoadResult::OutOfBounds => return Ok(0),
            LoadResult::NotLoad => {}
        }
        match insn.code {
            filter::LOAD_HEADER_LENGTH => {
                let Some(byte) = load_int(frame, insn.k, 1) else {
                    return Ok(0);
                };
                index = (byte & 0x0f) * 4;
            }
            filter::SUBTRACT_INDEX => acc = acc.wrapping_sub(index),
            filter::AND => acc &= insn.k,
            filter::EQUAL => pc += branch_offset(acc == insn.k, insn.jt, insn.jf),
            filter::GREATER => pc += branch_offset(acc > insn.k, insn.jt, insn.jf),
            filter::GREATER_EQUAL => pc += branch_offset(acc >= insn.k, insn.jt, insn.jf),
            filter::GREATER_EQUAL_INDEX => pc += branch_offset(acc >= index, insn.jt, insn.jf),
            filter::ANY_BITS => pc += branch_offset(acc & insn.k != 0, insn.jt, insn.jf),
            filter::JUMP => pc += usize::try_from(insn.k).map_err(|_| "jump")?,
            filter::RETURN => return Ok(insn.k),
            _ => return Err("unsupported bpf opcode"),
        }
    }
    Err("program did not terminate")
}
