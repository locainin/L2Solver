//! Fixed records exchanged by the isolated lab launcher and supervisor

use std::io;

use super::{
    manifest::{Manifest, NamespaceId},
    report::{ArpLabCompletion, ArpLabEvidence, ArpLabReport},
};

const VERSION: u8 = 1;
const HELLO: u8 = 0x40;
const AUTHORIZE: u8 = 0x41;
const READY: u8 = 0x42;
const REPORT: u8 = 0x43;
const CLEANUP_READY: u8 = 0x44;
const CLEANUP_AUTHORIZE: u8 = 0x45;

pub(super) fn encode_hello(challenge: [u8; 16]) -> [u8; 18] {
    challenge_record(HELLO, challenge)
}

pub(super) fn decode_hello(input: &[u8]) -> io::Result<[u8; 16]> {
    decode_challenge(input, HELLO)
}

pub(super) fn encode_authorization(challenge: [u8; 16]) -> [u8; 18] {
    challenge_record(AUTHORIZE, challenge)
}

pub(super) fn decode_authorization(input: &[u8]) -> io::Result<[u8; 16]> {
    decode_challenge(input, AUTHORIZE)
}

pub(super) const fn encode_cleanup_ready() -> [u8; 2] {
    [CLEANUP_READY, VERSION]
}

pub(super) fn decode_cleanup_ready(input: &[u8]) -> io::Result<()> {
    decode_marker(input, CLEANUP_READY)
}

pub(super) const fn encode_cleanup_authorization() -> [u8; 2] {
    [CLEANUP_AUTHORIZE, VERSION]
}

pub(super) fn decode_cleanup_authorization(input: &[u8]) -> io::Result<()> {
    decode_marker(input, CLEANUP_AUTHORIZE)
}

pub(super) fn encode_ready(manifest: &Manifest) -> io::Result<Vec<u8>> {
    let encoded = manifest.encode();
    let mut record = Vec::new();
    record
        .try_reserve_exact(encoded.len() + 2)
        .map_err(|_| io::Error::other("could not reserve ARP lab record"))?;
    record.extend_from_slice(&[READY, VERSION]);
    record.extend_from_slice(&encoded);
    Ok(record)
}

pub(super) fn decode_ready(input: &[u8], parent: NamespaceId) -> io::Result<Manifest> {
    let [READY, VERSION, encoded @ ..] = input else {
        return Err(invalid());
    };
    Manifest::decode(encoded, parent)
}

pub(super) const fn encode_report(report: ArpLabReport) -> [u8; 5] {
    [
        REPORT,
        VERSION,
        evidence_code(report.evidence()),
        completion_code(report.restoration()),
        completion_code(report.topology_cleanup()),
    ]
}

pub(super) fn decode_report(input: &[u8]) -> io::Result<ArpLabReport> {
    let [REPORT, VERSION, evidence, restoration, cleanup] = input else {
        return Err(invalid());
    };
    Ok(ArpLabReport::new(
        decode_evidence(*evidence)?,
        decode_completion(*restoration)?,
        decode_completion(*cleanup)?,
    ))
}

fn challenge_record(kind: u8, challenge: [u8; 16]) -> [u8; 18] {
    let mut record = [0; 18];
    record[0] = kind;
    record[1] = VERSION;
    record[2..].copy_from_slice(&challenge);
    record
}

fn decode_challenge(input: &[u8], expected: u8) -> io::Result<[u8; 16]> {
    let [kind, VERSION, challenge @ ..] = input else {
        return Err(invalid());
    };
    if *kind != expected {
        return Err(invalid());
    }
    challenge.try_into().map_err(|_| invalid())
}

fn decode_marker(input: &[u8], expected: u8) -> io::Result<()> {
    if input == [expected, VERSION] {
        Ok(())
    } else {
        Err(invalid())
    }
}

const fn evidence_code(value: ArpLabEvidence) -> u8 {
    match value {
        ArpLabEvidence::RedirectionObserved => 0,
        ArpLabEvidence::NoRedirectionObserved => 1,
        ArpLabEvidence::Incomplete => 2,
    }
}

fn decode_evidence(value: u8) -> io::Result<ArpLabEvidence> {
    match value {
        0 => Ok(ArpLabEvidence::RedirectionObserved),
        1 => Ok(ArpLabEvidence::NoRedirectionObserved),
        2 => Ok(ArpLabEvidence::Incomplete),
        _ => Err(invalid()),
    }
}

const fn completion_code(value: ArpLabCompletion) -> u8 {
    match value {
        ArpLabCompletion::NotStarted => 0,
        ArpLabCompletion::Confirmed => 1,
        ArpLabCompletion::Unconfirmed => 2,
    }
}

fn decode_completion(value: u8) -> io::Result<ArpLabCompletion> {
    match value {
        0 => Ok(ArpLabCompletion::NotStarted),
        1 => Ok(ArpLabCompletion::Confirmed),
        2 => Ok(ArpLabCompletion::Unconfirmed),
        _ => Err(invalid()),
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid ARP lab record")
}

#[cfg(test)]
#[path = "../../tests/arp_lab/protocol.rs"]
mod tests;
