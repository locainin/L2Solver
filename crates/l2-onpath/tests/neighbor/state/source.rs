use std::{
    error::Error,
    net::{Ipv4Addr, Ipv6Addr},
    ops::Range,
};

use l2_onpath::neighbor::state::{
    StateRecordClaim, StateRecordReference, StateSource, StateSourceError, StateSourceQuality,
};
use l2_onpath::{
    AgentId, ClockDomainId, ClockStamp, EvidenceSourceId, InterfaceBindingRequest, MAX_STIMULI,
    MacAddress, RunId,
};
use sha2::{Digest, Sha256};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn claim() -> TestResult<StateRecordClaim> {
    Ok(StateRecordClaim {
        run_id: RunId::from_recorded([0x11; 16])?,
        observer: AgentId::new([0x22; 16])?,
        interface: InterfaceBindingRequest::new(1, 2, 3, 4)?,
        subject: AgentId::new([0x33; 16])?,
        address: Ipv4Addr::new(192, 0, 2, 1).into(),
        binding: Some(MacAddress::new([2, 0, 0, 0, 0, 0x11])?),
        observed_at: ClockStamp::new(ClockDomainId::new([0x44; 16])?, 5)?,
    })
}

const fn quality() -> StateSourceQuality {
    StateSourceQuality {
        complete: true,
        dropped_records: 0,
    }
}

#[track_caller]
fn assert_patch_invalid(base: &[u8], range: Range<usize>, patch: &[u8]) -> TestResult {
    let mut bytes = base.to_vec();
    bytes
        .get_mut(range)
        .ok_or("missing encoded field")?
        .copy_from_slice(patch);
    assert!(matches!(
        StateSource::from_bytes(&bytes),
        Err(StateSourceError::InvalidEncoding)
    ));
    Ok(())
}

#[test]
fn valid_source_references_and_tampered_bytes() -> TestResult {
    let original = claim()?;
    let source = StateSource::from_records(quality(), &[original])?;
    let reference = StateRecordReference::new(source.source(), 1)?;
    let resolved = source.resolve(reference)?;
    assert_eq!(
        (reference.source(), reference.record_number()),
        (source.source(), 1)
    );
    assert_eq!(
        (
            resolved.reference(),
            resolved.record(),
            resolved.quality(),
            source.len()
        ),
        (reference, original, quality(), 1)
    );

    assert!(matches!(
        StateRecordReference::new(source.source(), 0),
        Err(StateSourceError::ZeroRecord)
    ));
    assert!(matches!(
        source.resolve(StateRecordReference::new(
            EvidenceSourceId::from_bytes([9; 32]),
            1
        )?),
        Err(StateSourceError::SourceMismatch)
    ));
    assert!(matches!(
        source.resolve(StateRecordReference::new(source.source(), 2)?),
        Err(StateSourceError::RecordOutOfBounds)
    ));

    let mut changed = source.bytes().to_vec();
    *changed.last_mut().ok_or("state source is empty")? ^= 1;
    assert!(matches!(
        StateSource::from_bytes(&changed)?.resolve(reference),
        Err(StateSourceError::SourceMismatch)
    ));
    Ok(())
}

#[test]
fn canonical_bytes_truncation_and_trailing_bytes() -> TestResult {
    let source = StateSource::from_records(quality(), &[claim()?])?;

    // Assemble the documented wire format independently from the encoder
    let mut expected = b"L2STATE\0\x01\x01".to_vec();
    for chunk in [
        &0_u64.to_be_bytes()[..],
        &1_u16.to_be_bytes(),
        &[0x11; 16],
        &[0x22; 16],
        &1_u64.to_be_bytes(),
        &2_u64.to_be_bytes(),
        &3_u32.to_be_bytes(),
        &4_u32.to_be_bytes(),
        &[0x33; 16],
        &[4, 192, 0, 2, 1],
        &[0; 12],
        &[1, 2, 0, 0, 0, 0, 0x11],
        &[0x44; 16],
        &5_u64.to_be_bytes(),
    ] {
        expected.extend_from_slice(chunk);
    }
    assert_eq!(source.bytes(), expected);
    assert_eq!(
        source.source(),
        EvidenceSourceId::from_bytes(Sha256::digest(&expected).into())
    );

    let bytes = source.bytes();
    for end in 0..bytes.len() {
        let shortened = bytes.get(..end).ok_or("invalid prefix")?;
        assert!(matches!(
            StateSource::from_bytes(shortened),
            Err(StateSourceError::InvalidEncoding)
        ));
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(matches!(
        StateSource::from_bytes(&trailing),
        Err(StateSourceError::InvalidEncoding)
    ));
    Ok(())
}

#[test]
fn ipv6_absence_distinct_records_and_bounds() -> TestResult {
    let mut v6 = claim()?;
    v6.address = "2001:db8::5".parse()?;
    v6.binding = None;
    let lossy = StateSourceQuality {
        complete: false,
        dropped_records: 3,
    };
    let v6_source = StateSource::from_records(lossy, &[v6])?;
    let resolved = StateSource::from_bytes(v6_source.bytes())?
        .resolve(StateRecordReference::new(v6_source.source(), 1)?)?;
    assert_eq!((resolved.record(), resolved.quality()), (v6, lossy));

    let first = claim()?;
    let second = StateRecordClaim {
        address: Ipv4Addr::new(198, 51, 100, 4).into(),
        binding: None,
        ..first
    };
    let two = StateSource::from_records(quality(), &[first, second])?;
    assert_eq!((two.len(), two.is_empty()), (2, false));
    assert_eq!(
        two.resolve(StateRecordReference::new(two.source(), 1)?)?
            .record(),
        first
    );
    assert_eq!(
        two.resolve(StateRecordReference::new(two.source(), 2)?)?
            .record(),
        second
    );
    assert!(matches!(
        two.resolve(StateRecordReference::new(two.source(), u64::MAX)?),
        Err(StateSourceError::RecordOutOfBounds)
    ));

    let empty = StateSource::from_records(quality(), &[])?;
    assert_eq!((empty.is_empty(), empty.len()), (true, 0));
    assert!(matches!(
        empty.resolve(StateRecordReference::new(empty.source(), 1)?),
        Err(StateSourceError::RecordOutOfBounds)
    ));

    let records = vec![claim()?; MAX_STIMULI + 1];
    let maximum = StateSource::from_records(
        quality(),
        records
            .get(..MAX_STIMULI)
            .ok_or("missing bounded records")?,
    )?;
    assert_eq!(maximum.len(), MAX_STIMULI);
    assert_eq!(
        maximum
            .resolve(StateRecordReference::new(
                maximum.source(),
                u64::try_from(MAX_STIMULI)?
            )?)?
            .record(),
        first
    );
    assert!(matches!(
        StateSource::from_records(quality(), &records),
        Err(StateSourceError::RecordLimit)
    ));

    let mut oversized_header = empty.bytes().to_vec();
    oversized_header
        .get_mut(18..20)
        .ok_or("missing record count")?
        .copy_from_slice(&u16::try_from(MAX_STIMULI + 1)?.to_be_bytes());
    assert!(matches!(
        StateSource::from_bytes(&oversized_header),
        Err(StateSourceError::RecordLimit)
    ));
    Ok(())
}

#[test]
fn invalid_addresses_macs_and_noncanonical_encodings_rejected() -> TestResult {
    for address in [
        "0.0.0.0",
        "127.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "::1",
        "ff02::1",
    ] {
        let mut record = claim()?;
        record.address = address.parse()?;
        record.binding = None;
        assert!(matches!(
            StateSource::from_records(quality(), &[record]),
            Err(StateSourceError::InvalidAddress)
        ));
    }

    let ipv4_src = StateSource::from_records(quality(), &[claim()?])?;
    for address in [[0, 0, 0, 0], [127, 0, 0, 1], [224, 0, 0, 1], [255; 4]] {
        assert_patch_invalid(ipv4_src.bytes(), 93..97, &address)?;
    }
    for mac in [[0; 6], [255; 6], [1, 0, 0, 0, 0, 1]] {
        assert_patch_invalid(ipv4_src.bytes(), 110..116, &mac)?;
    }
    let ipv6_src = StateSource::from_records(
        quality(),
        &[StateRecordClaim {
            address: "2001:db8::5".parse()?,
            ..claim()?
        }],
    )?;
    for address in ["::", "::1", "ff02::1"] {
        let parsed: Ipv6Addr = address.parse()?;
        assert_patch_invalid(ipv6_src.bytes(), 93..109, &parsed.octets())?;
    }

    // Single-byte corruptions (marker, version, completeness, family, v4 pad, binding flag, multicast MAC, absent+MAC)
    for (offset, value) in [
        (0, 0),
        (8, 2),
        (9, 2),
        (92, 5),
        (97, 1),
        (109, 2),
        (110, 1),
        (109, 0),
    ] {
        assert_patch_invalid(ipv4_src.bytes(), offset..(offset + 1), &[value])?;
    }
    // Zeroed identities, interface, clock domain, and local ticks
    for range in [20..36, 36..52, 52..60, 76..92, 116..132, 132..140] {
        let zeros = vec![0_u8; range.len()];
        assert_patch_invalid(ipv4_src.bytes(), range, &zeros)?;
    }
    Ok(())
}

#[test]
fn state_source_error_display_and_source() {
    for (error, expected) in [
        (
            StateSourceError::RecordLimit,
            "state source record limit exceeded",
        ),
        (
            StateSourceError::InvalidAddress,
            "invalid neighbor address in state record",
        ),
        (
            StateSourceError::InvalidEncoding,
            "invalid state source encoding",
        ),
        (
            StateSourceError::ZeroRecord,
            "state record number must be nonzero",
        ),
        (
            StateSourceError::SourceMismatch,
            "state reference names another source",
        ),
        (
            StateSourceError::RecordOutOfBounds,
            "state record is outside the source",
        ),
        (
            StateSourceError::Allocation,
            "state source allocation failed",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
        assert!(Error::source(&error).is_none());
    }
}
