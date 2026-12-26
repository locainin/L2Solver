//! VTP Summary, Subset, and Advertisement Request frame encoding

use std::{net::Ipv4Addr, sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;
use md5::{Digest, Md5};

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until},
};

use super::super::{VtpObservation, VtpReport, wire};
use super::types::{
    VTP_DATABASE_INTERVAL, VTP_DATABASE_SENDS, VTP_DIGEST_PADDING, VTP_SNAP, VTP_SUBSET_HEADER_LEN,
    VTP_SUMMARY_LEN, VtpEthernetVlan, VtpProbeError, VtpVersion,
};

pub(super) fn build_database_frames(
    source_mac: MacAddress,
    version: VtpVersion,
    domain: &[u8],
    revision: u32,
    updater: Ipv4Addr,
    vlans: &[VtpEthernetVlan],
) -> Result<[Vec<u8>; VTP_DATABASE_SENDS as usize], VtpProbeError> {
    let records = encode_records(vlans)?;
    let summary = encode_summary(source_mac, version, domain, revision, updater, &records)?;
    let subset = encode_subset_database(source_mac, version, domain, revision, &records)?;
    Ok([summary, subset])
}

pub(super) fn encode_records(vlans: &[VtpEthernetVlan]) -> Result<Vec<u8>, VtpProbeError> {
    let mut total_len = 0_usize;
    for vlan in vlans {
        let padded_name_len = vlan.name.len().div_ceil(4) * 4;
        let extension_len = vlan
            .tlvs
            .iter()
            .try_fold(0_usize, |acc, tlv| {
                acc.checked_add(2 + tlv.values.len() * 2)
            })
            .ok_or(VtpProbeError::InvalidDatabase)?;
        let record_len = 12_usize
            .checked_add(padded_name_len)
            .and_then(|length| length.checked_add(extension_len))
            .ok_or(VtpProbeError::InvalidDatabase)?;
        total_len = total_len
            .checked_add(record_len)
            .ok_or(VtpProbeError::InvalidDatabase)?;
    }
    let mut records = Vec::with_capacity(total_len);
    for vlan in vlans {
        let padded_name_len = vlan.name.len().div_ceil(4) * 4;
        let extension_len: usize = vlan.tlvs.iter().map(|tlv| 2 + tlv.values.len() * 2).sum();
        let record_len = 12 + padded_name_len + extension_len;
        records.extend_from_slice(&[
            u8::try_from(record_len).map_err(|_| VtpProbeError::InvalidDatabase)?,
            vlan.status,
            vlan.vlan_type,
            u8::try_from(vlan.name.len()).map_err(|_| VtpProbeError::InvalidDatabase)?,
        ]);
        records.extend_from_slice(&vlan.id.to_be_bytes());
        records.extend_from_slice(&vlan.mtu.to_be_bytes());
        records.extend_from_slice(&vlan.said.to_be_bytes());
        records.extend_from_slice(&vlan.name);
        records.resize(records.len() + padded_name_len - vlan.name.len(), 0);
        for tlv in &vlan.tlvs {
            records.push(tlv.tag);
            records
                .push(u8::try_from(tlv.values.len()).map_err(|_| VtpProbeError::InvalidDatabase)?);
            for value in &tlv.values {
                records.extend_from_slice(&value.to_be_bytes());
            }
        }
    }
    Ok(records)
}

fn start_vtp_frame(
    source_mac: MacAddress,
    vtp_len_hint: usize,
    version: VtpVersion,
    message_type: u8,
    followers_or_seq: u8,
    domain: &[u8],
) -> Result<(Vec<u8>, usize), VtpProbeError> {
    let mut frame = crate::wire::start_8023_frame(
        crate::cisco_snap::CISCO_MULTICAST,
        source_mac.bytes(),
        VTP_SNAP.len() + vtp_len_hint,
    );
    frame.extend_from_slice(&VTP_SNAP);
    let vtp_offset = frame.len();
    frame.extend_from_slice(&[
        version.wire(),
        message_type,
        followers_or_seq,
        u8::try_from(domain.len()).map_err(|_| VtpProbeError::InvalidDomain)?,
    ]);
    frame.extend_from_slice(domain);
    frame.resize(vtp_offset + 36, 0);
    Ok((frame, vtp_offset))
}

fn encode_summary(
    source_mac: MacAddress,
    version: VtpVersion,
    domain: &[u8],
    revision: u32,
    updater: Ipv4Addr,
    records: &[u8],
) -> Result<Vec<u8>, VtpProbeError> {
    let (mut frame, vtp_offset) =
        start_vtp_frame(source_mac, VTP_SUMMARY_LEN, version, 1, 1, domain)?;
    frame.extend_from_slice(&revision.to_be_bytes());
    frame.extend_from_slice(&updater.octets());
    frame.extend_from_slice(&[0; 12]);
    frame.extend_from_slice(&[0; 16]);
    // Stream the VTP MD5 digest directly over the single frame buffer
    let mut hasher = Md5::new();
    hasher.update(VTP_DIGEST_PADDING);
    hasher.update(
        frame
            .get(vtp_offset..)
            .ok_or(VtpProbeError::InvalidDatabase)?,
    );
    hasher.update(records);
    hasher.update(VTP_DIGEST_PADDING);
    let digest: [u8; 16] = hasher.finalize().into();
    frame
        .get_mut(vtp_offset + 56..vtp_offset + 72)
        .ok_or(VtpProbeError::InvalidDatabase)?
        .copy_from_slice(&digest);
    crate::wire::finish_8023_frame(&mut frame)
        .ok_or(VtpProbeError::Encode(l2_core::EncodeError::LengthOverflow))?;
    Ok(frame)
}

pub(super) fn encode_subset_database(
    source_mac: MacAddress,
    version: VtpVersion,
    domain: &[u8],
    revision: u32,
    records: &[u8],
) -> Result<Vec<u8>, VtpProbeError> {
    let (mut frame, _) = start_vtp_frame(
        source_mac,
        VTP_SUBSET_HEADER_LEN + records.len(),
        version,
        2,
        1,
        domain,
    )?;
    frame.extend_from_slice(&revision.to_be_bytes());
    frame.extend_from_slice(records);
    crate::wire::finish_8023_frame(&mut frame)
        .ok_or(VtpProbeError::Encode(l2_core::EncodeError::LengthOverflow))?;
    Ok(frame)
}

pub(super) fn encode_request(
    source_mac: MacAddress,
    version: VtpVersion,
    domain: &[u8],
    start_value: u16,
) -> Result<Vec<u8>, VtpProbeError> {
    let (mut frame, _) = start_vtp_frame(source_mac, 38, version, 3, 0, domain)?;
    frame.extend_from_slice(&start_value.to_be_bytes());
    crate::wire::finish_8023_frame(&mut frame)
        .ok_or(VtpProbeError::Encode(l2_core::EncodeError::LengthOverflow))?;
    Ok(frame)
}

pub(super) fn classify_vtp_frame(
    frame: l2_capture::CapturedFrame,
) -> CollectAction<VtpObservation> {
    wire::classify(frame.bytes()).map_or(CollectAction::Unmatched, |evidence| {
        CollectAction::Retain(VtpObservation { frame, evidence })
    })
}

pub(super) fn run_database_transaction(
    frames: &[Vec<u8>; VTP_DATABASE_SENDS as usize],
    limits: Limits,
    link: &mut impl ActiveLink,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<VtpReport, RunError> {
    let collected = collect_sequence_until(
        link,
        frames.iter().map(Vec::as_slice),
        VTP_DATABASE_INTERVAL,
        limits,
        cancelled,
        deadline,
        MAX_OBSERVATIONS,
        |frame, _| classify_vtp_frame(frame),
    )?;
    Ok(VtpReport {
        observations: collected.observations,
        unmatched_packets: collected.unmatched_packets,
        summary: collected.summary,
    })
}
