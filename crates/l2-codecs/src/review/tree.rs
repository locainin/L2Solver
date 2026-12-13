//! Spanning tree extensions beyond the baseline BPDU decoder

use super::Fields;
use crate::{StpFlags, StpTimers, decode_stp};

pub(super) fn spanning_tree(bpdu: &[u8]) -> Option<Fields> {
    if bpdu.starts_with(&[0, 0, 3]) {
        return mstp(bpdu);
    }
    let frame = decode_stp(bpdu).ok()?;
    if frame.llc.is_some() {
        return None;
    }
    let mut fields = Fields::from([
        ("stp.version", u64::from(frame.version_id)),
        ("stp.bpdu_type", frame.type_id.into()),
    ]);
    if let Some(timers) = frame.timers {
        fields.insert("stp.flags", frame.flags.raw.into());
        common(&mut fields, timers, frame.flags, frame.version_id);
    }
    Some(fields)
}

fn mstp(bpdu: &[u8]) -> Option<Fields> {
    let (header, extension) = bpdu.split_first_chunk::<36>()?;
    let [0, 0, 3, 2, flags, .., 0] = *header else {
        return None;
    };
    let timers = mst_timers(header)?;
    let (length, body) = extension.split_first_chunk::<2>()?;
    let declared = u16::from_be_bytes(*length);
    // Version 3 contains a fixed CIST block followed by complete MSTI records
    let (cist, instances) = body
        .get(..usize::from(declared))?
        .split_first_chunk::<64>()?;
    let [0, .., hops] = *cist else { return None };
    // Skip the region name and digest, retaining only revision and CIST path cost
    let revision = u16::from_be_bytes(cist.get(33..35)?.try_into().ok()?);
    let path_cost = super::number(cist.get(51..55)?)?;
    let (records, tail) = instances.as_chunks::<16>();
    if !tail.is_empty() {
        return None;
    }
    let mut result = Fields::from([
        ("stp.version", 3),
        ("stp.bpdu_type", 2),
        ("stp.flags", flags.into()),
        ("mstp.config_revision", revision.into()),
        ("mstp.internal_root_cost", path_cost.into()),
        ("mstp.version_3_length", declared.into()),
        ("mstp.instance_count", records.len() as u64),
        ("mstp.remaining_hops", hops.into()),
    ]);
    common(&mut result, timers, StpFlags::from_wire(flags), 3);
    summarize_instances(&mut result, records);
    Some(result)
}

fn mst_timers(header: &[u8; 36]) -> Option<StpTimers> {
    let [age, max, hello, delay] = header.get(27..35)?.as_chunks::<2>().0 else {
        return None;
    };
    Some(StpTimers {
        message_age: u16::from_be_bytes(*age),
        max_age: u16::from_be_bytes(*max),
        hello_time: u16::from_be_bytes(*hello),
        forward_delay: u16::from_be_bytes(*delay),
    })
}

fn summarize_instances(fields: &mut Fields, records: &[[u8; 16]]) {
    let Some([.., first]) = records.first() else {
        return;
    };
    let (mut min, mut max) = (*first, *first);
    let (mut forwarding, mut changes, mut learning) = (0, 0, 0);
    let mut master = 0;
    // Ignore each regional root, cost, and priority block
    for &[raw, .., hops] in records {
        let flags = StpFlags::from_wire(raw);
        master += u64::from(raw >> 7);
        min = min.min(hops);
        max = max.max(hops);
        forwarding += u64::from(flags.forwarding());
        changes += u64::from(flags.topology_change());
        learning += u64::from(flags.learning());
    }
    fields.extend([
        ("mstp.master_count", master),
        ("mstp.min_remaining_hops", u64::from(min)),
        ("mstp.max_remaining_hops", max.into()),
        ("mstp.forwarding_count", forwarding),
        ("mstp.learning_count", learning),
        ("mstp.topology_change_count", changes),
    ]);
}

fn common(fields: &mut Fields, timers: StpTimers, flags: StpFlags, version: u8) {
    // Retain 1/256-second precision at the expiry boundary
    fields.extend([
        ("stp.message_age_ticks", u64::from(timers.message_age)),
        ("stp.max_age_ticks", timers.max_age.into()),
        ("stp.hello_time_ticks", timers.hello_time.into()),
        ("stp.forward_delay_ticks", timers.forward_delay.into()),
        (
            "stp.age_expired",
            u64::from(timers.message_age >= timers.max_age),
        ),
        ("stp.topology_change", flags.topology_change().into()),
        (
            "stp.topology_change_ack",
            flags.topology_change_ack().into(),
        ),
    ]);
    // Classic configuration BPDUs reserve the other six bits
    if version >= 2 {
        fields.extend([
            ("stp.port_role", u64::from((flags.raw >> 2) & 3)),
            ("stp.proposal", flags.proposal().into()),
            ("stp.learning", flags.learning().into()),
            ("stp.forwarding", flags.forwarding().into()),
            ("stp.agreement", flags.agreement().into()),
        ]);
    }
}

pub(super) fn pvst(bpdu: &[u8]) -> Option<Fields> {
    // A SNAP payload begins with a raw BPDU, never another LLC envelope
    let frame = decode_stp(bpdu).ok()?;
    if frame.llc.is_some() {
        return None;
    }
    let mut result = Fields::from([
        ("pvst.version", u64::from(frame.version_id)),
        ("pvst.bpdu_type", frame.type_id.into()),
    ]);
    if let Some(timers) = frame.timers {
        result.insert("pvst.flags", frame.flags.raw.into());
        common(&mut result, timers, frame.flags, frame.version_id);
        // Some captures include a single alignment octet before the origin TLV
        match frame.padding {
            [] | [0] => (),
            [0, 0, 0, 2, hi, lo] | [0, 0, 0, 0, 2, hi, lo] => {
                result.insert("pvst.origin_tlv", 1);
                let origin = u16::from_be_bytes([*hi, *lo]);
                result.insert("pvst.origin_valid", (1..=4094).contains(&origin).into());
            }
            _ => return None,
        }
    }
    Some(result)
}
