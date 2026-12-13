use std::{error::Error, net::Ipv4Addr};

use l2_onpath::neighbor::{
    arp::{ArpScope, ArpSnapshotError, ModeledArpSnapshots, ModeledBindingRelation},
    state::{
        StateRecordClaim, StateRecordReference, StateSource, StateSourceError, StateSourceQuality,
        VerifiedStateRecord,
    },
};
use l2_onpath::{
    AgentId, ClockDomainId, ClockStamp, EvidenceSourceId, InterfaceBindingRequest, MacAddress,
    RunId,
};

use super::fixture;

const fn clean() -> StateSourceQuality {
    StateSourceQuality {
        complete: true,
        dropped_records: 0,
    }
}

fn claims(scope: ArpScope) -> Result<(StateRecordClaim, StateRecordClaim), Box<dyn Error>> {
    let before = StateRecordClaim {
        run_id: fixture::run_id()?,
        observer: scope.observer().id(),
        interface: scope.observer().interface(),
        subject: scope.subject().id(),
        address: scope.subject().binding().address(),
        binding: Some(scope.subject().binding().mac()),
        observed_at: ClockStamp::new(ClockDomainId::new([0x41; 16])?, 10)?,
    };
    let after = StateRecordClaim {
        observed_at: ClockStamp::new(before.observed_at.domain(), 20)?,
        ..before
    };
    Ok((before, after))
}

fn resolve(
    record: StateRecordClaim,
    quality: StateSourceQuality,
) -> Result<VerifiedStateRecord, Box<dyn Error>> {
    let source = StateSource::from_records(quality, &[record])?;
    Ok(source.resolve(StateRecordReference::new(source.source(), 1)?)?)
}

fn compare(
    scope: ArpScope,
    before: StateRecordClaim,
    after: StateRecordClaim,
) -> Result<ModeledArpSnapshots, Box<dyn Error>> {
    Ok(ModeledArpSnapshots::new(
        fixture::run_id()?,
        scope,
        resolve(before, clean())?,
        resolve(after, clean())?,
    )?)
}

fn assert_error(
    scope: ArpScope,
    before: StateRecordClaim,
    after: StateRecordClaim,
    expected: ArpSnapshotError,
) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        ModeledArpSnapshots::new(
            fixture::run_id()?,
            scope,
            resolve(before, clean())?,
            resolve(after, clean())?,
        ),
        Err(expected),
        "before {before:?}, after {after:?}"
    );
    Ok(())
}

#[test]
fn relations() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let (before, mut after) = claims(scope)?;
    assert_eq!(
        compare(scope, before, after)?.relation(),
        ModeledBindingRelation::Unchanged
    );

    after.binding = Some(scope.sender().binding().mac());
    assert_eq!(
        compare(scope, before, after)?.relation(),
        ModeledBindingRelation::MatchingConflict
    );

    after.binding = None;
    assert_eq!(
        compare(scope, before, after)?.relation(),
        ModeledBindingRelation::Absent
    );

    after.binding = Some(MacAddress::new([2, 0, 0, 0, 0, 99])?);
    assert_eq!(
        compare(scope, before, after)?.relation(),
        ModeledBindingRelation::OtherBinding
    );

    // A control sender is the subject and never represents a conflict
    let control = fixture::control()?;
    let (before, mut after) = claims(control)?;
    assert_eq!(
        compare(control, before, after)?.relation(),
        ModeledBindingRelation::Unchanged
    );
    after.binding = Some(MacAddress::new([2, 0, 0, 0, 0, 99])?);
    assert_eq!(
        compare(control, before, after)?.relation(),
        ModeledBindingRelation::OtherBinding
    );
    let previous = StateRecordClaim {
        binding: after.binding,
        ..before
    };
    after.binding = Some(control.subject().binding().mac());
    assert_eq!(
        compare(control, previous, after)?.relation(),
        ModeledBindingRelation::OtherBinding
    );
    Ok(())
}

#[test]
fn preexisting_bindings() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let (mut before, mut after) = claims(scope)?;
    before.binding = Some(scope.sender().binding().mac());
    after.binding = before.binding;
    assert_eq!(
        compare(scope, before, after)?.relation(),
        ModeledBindingRelation::Unchanged
    );
    before.binding = None;
    after.binding = None;
    assert_eq!(
        compare(scope, before, after)?.relation(),
        ModeledBindingRelation::Absent
    );
    Ok(())
}

#[test]
fn scope_validation() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let (before, after) = claims(scope)?;
    let mut bad = before;
    bad.run_id = RunId::from_recorded([0x54; 16])?;
    let mut other = before;
    other.observer = scope.sender().id();
    let mut subject_as_observer = before;
    subject_as_observer.observer = scope.subject().id();
    let mut wrong_interface = before;
    wrong_interface.interface = InterfaceBindingRequest::new(1, 1, 9, 1)?;
    let mut wrong_subject = before;
    wrong_subject.subject = AgentId::new([0x55; 16])?;
    let mut sender_as_subject = before;
    sender_as_subject.subject = scope.sender().id();
    let mut wrong_address = before;
    wrong_address.address = Ipv4Addr::new(192, 0, 2, 99).into();
    for (invalid, expected) in [
        (bad, ArpSnapshotError::RunMismatch),
        (other, ArpSnapshotError::ScopeMismatch),
        (subject_as_observer, ArpSnapshotError::ScopeMismatch),
        (wrong_interface, ArpSnapshotError::ScopeMismatch),
        (wrong_subject, ArpSnapshotError::ScopeMismatch),
        (sender_as_subject, ArpSnapshotError::ScopeMismatch),
        (wrong_address, ArpSnapshotError::ScopeMismatch),
    ] {
        assert_error(scope, invalid, after, expected)?;
        let invalid_after = StateRecordClaim {
            observed_at: after.observed_at,
            ..invalid
        };
        assert_error(scope, before, invalid_after, expected)?;
    }
    for interface in [
        InterfaceBindingRequest::new(2, 1, 1, 1)?,
        InterfaceBindingRequest::new(1, 2, 1, 1)?,
        InterfaceBindingRequest::new(1, 1, 1, 105)?,
    ] {
        let wrong_before = StateRecordClaim {
            interface,
            ..before
        };
        let wrong_after = StateRecordClaim { interface, ..after };
        assert_error(scope, wrong_before, after, ArpSnapshotError::ScopeMismatch)?;
        assert_error(scope, before, wrong_after, ArpSnapshotError::ScopeMismatch)?;
    }
    let wrong_run_before = StateRecordClaim {
        run_id: bad.run_id,
        ..before
    };
    let wrong_run_after = StateRecordClaim {
        run_id: bad.run_id,
        ..after
    };
    assert_error(
        scope,
        wrong_run_before,
        wrong_run_after,
        ArpSnapshotError::RunMismatch,
    )?;
    Ok(())
}

#[test]
fn clock_validation() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let (before, mut after) = claims(scope)?;
    after.observed_at = ClockStamp::new(ClockDomainId::new([0x42; 16])?, 20)?;
    assert_error(scope, before, after, ArpSnapshotError::ClockDomainMismatch)?;
    after.observed_at = before.observed_at;
    assert_error(scope, before, after, ArpSnapshotError::InvalidTimeOrder)?;
    after.observed_at = ClockStamp::new(before.observed_at.domain(), 9)?;
    assert_error(scope, before, after, ArpSnapshotError::InvalidTimeOrder)?;
    Ok(())
}

#[test]
fn source_quality() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let (before, after) = claims(scope)?;
    for quality in [
        StateSourceQuality {
            complete: false,
            dropped_records: 0,
        },
        StateSourceQuality {
            complete: true,
            dropped_records: 1,
        },
    ] {
        assert_eq!(
            ModeledArpSnapshots::new(
                fixture::run_id()?,
                scope,
                resolve(before, quality)?,
                resolve(after, clean())?
            ),
            Err(ArpSnapshotError::IncompleteSource)
        );
        assert_eq!(
            ModeledArpSnapshots::new(
                fixture::run_id()?,
                scope,
                resolve(before, clean())?,
                resolve(after, quality)?
            ),
            Err(ArpSnapshotError::IncompleteSource)
        );
    }
    Ok(())
}

#[test]
fn source_references() -> Result<(), Box<dyn Error>> {
    let scope = fixture::conflict()?;
    let (before, after) = claims(scope)?;
    let source = StateSource::from_records(clean(), &[before, after])?;
    let before_ref = StateRecordReference::new(source.source(), 1)?;
    let after_ref = StateRecordReference::new(source.source(), 2)?;
    let observations = ModeledArpSnapshots::new(
        fixture::run_id()?,
        scope,
        source.resolve(before_ref)?,
        source.resolve(after_ref)?,
    )?;
    assert_eq!(observations.before().reference(), before_ref);
    assert_eq!(observations.after().reference(), after_ref);
    assert_eq!(observations.before().record(), before);
    assert_eq!(observations.after().record(), after);
    assert_eq!(observations.scope(), scope);

    let mut changed = source.bytes().to_vec();
    *changed.last_mut().ok_or("missing source bytes")? ^= 1;
    let changed_source = StateSource::from_bytes(&changed)?;
    assert_eq!(
        changed_source.resolve(after_ref),
        Err(StateSourceError::SourceMismatch)
    );
    let missing = StateRecordReference::new(source.source(), 3)?;
    assert_eq!(
        source.resolve(missing),
        Err(StateSourceError::RecordOutOfBounds)
    );
    let wrong = StateRecordReference::new(EvidenceSourceId::from_bytes([9; 32]), 1)?;
    assert_eq!(source.resolve(wrong), Err(StateSourceError::SourceMismatch));
    Ok(())
}
