use std::error::Error;

use l2_onpath::{
    CommitmentSubject,
    neighbor::arp::{ArpProofError, ValidatedArpAnnouncement},
};

use super::fixture::{self, TestResult};

#[test]
fn valid_announcements_commit_exact_bytes_for_both_role_types() -> TestResult {
    for scope in [fixture::control()?, fixture::conflict()?] {
        let bytes = fixture::announcement(scope.sender());
        let proof = ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &bytes)?;
        let tx = proof.commitment();
        assert_eq!(
            (proof.scope(), tx.run_id()),
            (scope, fixture::run_id()?.into_bytes())
        );
        assert_eq!(
            (tx.sequence(), tx.interface()),
            (scope.stimulus().sequence(), scope.sender().interface())
        );
        assert_eq!(
            (tx.frame_length(), tx.subject()),
            (
                u64::try_from(bytes.len())?,
                CommitmentSubject::UnboundFrameClaim
            )
        );
    }
    let scope = fixture::conflict()?;
    let proof = ValidatedArpAnnouncement::from_frame(
        fixture::run_id()?,
        scope,
        &fixture::announcement(scope.sender()),
    )?;
    assert_eq!(
        proof.commitment().frame_hash(),
        [
            0x44, 0x5f, 0x13, 0xc3, 0xc7, 0x6a, 0xd8, 0x86, 0x02, 0x47, 0x29, 0xbb, 0xd0, 0x57,
            0xf9, 0x9b, 0xd9, 0xcf, 0x11, 0x9a, 0xea, 0x57, 0x1c, 0x31, 0x36, 0xb4, 0x07, 0xfc,
            0x9c, 0x76, 0x27, 0x5a,
        ]
    );
    Ok(())
}

#[test]
fn truncated_and_mismatched_ethernet_or_arp_fields_are_rejected() -> TestResult {
    let scope = fixture::conflict()?;
    let bytes = fixture::announcement(scope.sender());
    assert_eq!(bytes.len(), fixture::FRAME_LENGTH);
    for end in 0..fixture::FRAME_LENGTH {
        let prefix = bytes.get(..end).ok_or("bad fixture prefix")?;
        assert!(
            ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, prefix).is_err(),
            "length {end}"
        );
    }
    for (offset, replacement, expected) in [
        (0, &[2][..], ArpProofError::WrongDestination),
        (6, &[4], ArpProofError::WrongSource),
        (12, &[8, 0], ArpProofError::WrongEtherType),
        (14, &[0, 2], ArpProofError::InvalidArp),
        (16, &[0x86, 0xdd], ArpProofError::InvalidArp),
        (18, &[5], ArpProofError::InvalidArp),
        (19, &[16], ArpProofError::InvalidArp),
        (20, &[0, 2], ArpProofError::WrongOperation),
        (20, &[0, 3], ArpProofError::InvalidArp),
        (22, &[4], ArpProofError::WrongSenderHardware),
        (28, &[192, 0, 2, 2], ArpProofError::WrongProtocolAddress),
        (32, &[2], ArpProofError::WrongTargetHardware),
        (38, &[192, 0, 2, 2], ArpProofError::WrongProtocolAddress),
    ] {
        let mut changed = bytes.clone();
        fixture::overwrite(&mut changed, offset, replacement)?;
        assert_eq!(
            ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &changed),
            Err(expected),
            "offset {offset}"
        );
    }
    Ok(())
}

#[test]
fn tagged_and_overlong_frames_are_rejected_but_padding_is_committed() -> TestResult {
    let scope = fixture::conflict()?;
    let bytes = fixture::announcement(scope.sender());
    let original = ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &bytes)?;

    let mut tagged = Vec::from(bytes.get(..12).ok_or("missing ethernet addresses")?);
    tagged.extend_from_slice(&[0x81, 0, 0, 10, 8, 6]);
    tagged.extend_from_slice(bytes.get(14..).ok_or("missing arp payload")?);
    assert_eq!(
        ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &tagged),
        Err(ArpProofError::WrongEtherType)
    );

    for length in 0..=18 {
        let mut padded = bytes.clone();
        padded.extend(std::iter::repeat_n(0xa5, length));
        let proof = ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &padded)?;
        assert_eq!(
            proof.commitment().frame_length(),
            u64::try_from(padded.len())?
        );
        if length > 0 {
            assert_ne!(
                proof.commitment().frame_hash(),
                original.commitment().frame_hash()
            );
        }
    }
    let mut pad_a = bytes.clone();
    pad_a.extend_from_slice(&[0; 18]);
    let mut pad_b = pad_a.clone();
    fixture::overwrite(&mut pad_b, fixture::FRAME_LENGTH, &[1])?;
    assert_ne!(
        ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &pad_a)?
            .commitment()
            .frame_hash(),
        ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &pad_b)?
            .commitment()
            .frame_hash()
    );

    let mut overlong = bytes;
    overlong.extend_from_slice(&[0; 19]);
    assert_eq!(
        ValidatedArpAnnouncement::from_frame(fixture::run_id()?, scope, &overlong),
        Err(ArpProofError::FrameTooLong { length: 61 })
    );
    Ok(())
}

const LEAF_ERROR_CASES: &[(ArpProofError, &str)] = &[
    (ArpProofError::UnsupportedCheck, "unsupported ARP check"),
    (
        ArpProofError::SenderMismatch,
        "stimulus sender does not match the scope",
    ),
    (
        ArpProofError::Ipv4Required,
        "ARP scope requires IPv4 bindings",
    ),
    (
        ArpProofError::NonEthernetInterface,
        "ARP scope requires Ethernet interfaces",
    ),
    (
        ArpProofError::DuplicateAgent,
        "ARP observer must be a different agent",
    ),
    (
        ArpProofError::ConflictingIdentity,
        "one agent has conflicting endpoint identities",
    ),
    (
        ArpProofError::DuplicateInterface,
        "different agents share an interface",
    ),
    (
        ArpProofError::DuplicateAddress,
        "different agents share an IPv4 address",
    ),
    (
        ArpProofError::DuplicateMac,
        "different agents share a MAC address",
    ),
    (
        ArpProofError::FrameTooLong { length: 61 },
        "ARP frame length 61 exceeds 60 bytes",
    ),
    (
        ArpProofError::WrongEtherType,
        "frame does not carry untagged ARP",
    ),
    (
        ArpProofError::WrongDestination,
        "ARP announcement destination is not broadcast",
    ),
    (
        ArpProofError::WrongSource,
        "Ethernet source does not match the sender",
    ),
    (
        ArpProofError::InvalidArp,
        "invalid Ethernet/IPv4 ARP packet",
    ),
    (
        ArpProofError::WrongOperation,
        "ARP announcement is not a request",
    ),
    (
        ArpProofError::WrongSenderHardware,
        "ARP sender hardware does not match the sender",
    ),
    (
        ArpProofError::WrongProtocolAddress,
        "ARP protocol addresses do not match the subject",
    ),
    (
        ArpProofError::WrongTargetHardware,
        "ARP target hardware address is not zero",
    ),
];

#[test]
fn arp_proof_error_display_and_source() -> TestResult {
    for &(error, expected) in LEAF_ERROR_CASES {
        assert_eq!(error.to_string(), expected);
        assert!(Error::source(&error).is_none());
    }

    let Err(eth_err) = l2_core::decode(&[]) else {
        return Err("empty slice should fail Ethernet decode".into());
    };
    let scope = fixture::conflict()?;
    let Err(commit_err) =
        l2_onpath::TxCommitment::from_frame_claim([0; 16], 1, scope.sender().interface(), b"frame")
    else {
        return Err("zero run ID should fail commitment".into());
    };
    for (error, prefix) in [
        (ArpProofError::Ethernet(eth_err), "invalid Ethernet frame:"),
        (
            ArpProofError::Commitment(commit_err),
            "ARP frame commitment failed:",
        ),
    ] {
        let rendered = error.to_string();
        assert!(rendered.starts_with(prefix), "unexpected: {rendered}");
        assert!(Error::source(&error).is_some());
    }
    Ok(())
}
