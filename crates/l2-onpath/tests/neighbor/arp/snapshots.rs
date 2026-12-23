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

use super::fixture::{self, TestResult};

const fn clean() -> StateSourceQuality {
    StateSourceQuality {
        complete: true,
        dropped_records: 0,
    }
}

fn claims(scope: ArpScope) -> TestResult<(StateRecordClaim, StateRecordClaim)> {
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
) -> TestResult<VerifiedStateRecord> {
    let source = StateSource::from_records(quality, &[record])?;
    Ok(source.resolve(StateRecordReference::new(source.source(), 1)?)?)
}

fn compare(
    scope: ArpScope,
    before: StateRecordClaim,
    after: StateRecordClaim,
) -> TestResult<ModeledArpSnapshots> {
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
) -> TestResult {
    assert_eq!(
        ModeledArpSnapshots::new(
            fixture::run_id()?,
            scope,
            resolve(before, clean())?,
            resolve(after, clean())?
        ),
        Err(expected),
        "before {before:?}, after {after:?}"
    );
    Ok(())
}

#[test]
fn relations_and_preexisting_bindings() -> TestResult {
    let scope = fixture::conflict()?;
    let (before, after) = claims(scope)?;
    let other_mac = MacAddress::new([2, 0, 0, 0, 0, 99])?;
    let sender_mac = scope.sender().binding().mac();

    for (b_mac, a_mac, expected) in [
        (
            before.binding,
            before.binding,
            ModeledBindingRelation::Unchanged,
        ),
        (
            before.binding,
            Some(sender_mac),
            ModeledBindingRelation::MatchingConflict,
        ),
        (before.binding, None, ModeledBindingRelation::Absent),
        (
            before.binding,
            Some(other_mac),
            ModeledBindingRelation::OtherBinding,
        ),
        (
            Some(sender_mac),
            Some(sender_mac),
            ModeledBindingRelation::Unchanged,
        ),
        (
            None,
            Some(sender_mac),
            ModeledBindingRelation::MatchingConflict,
        ),
        (None, Some(other_mac), ModeledBindingRelation::OtherBinding),
        (None, None, ModeledBindingRelation::Absent),
    ] {
        let b = StateRecordClaim {
            binding: b_mac,
            ..before
        };
        let a = StateRecordClaim {
            binding: a_mac,
            ..after
        };
        assert_eq!(compare(scope, b, a)?.relation(), expected);
    }

    // A control sender is the subject and never represents a conflict
    let control = fixture::control()?;
    let (cb, ca) = claims(control)?;
    let sub_mac = Some(control.subject().binding().mac());
    for (b_mac, a_mac, expected) in [
        (sub_mac, sub_mac, ModeledBindingRelation::Unchanged),
        (
            sub_mac,
            Some(other_mac),
            ModeledBindingRelation::OtherBinding,
        ),
        (
            Some(other_mac),
            sub_mac,
            ModeledBindingRelation::OtherBinding,
        ),
        (None, sub_mac, ModeledBindingRelation::OtherBinding),
    ] {
        assert_eq!(
            compare(
                control,
                StateRecordClaim {
                    binding: b_mac,
                    ..cb
                },
                StateRecordClaim {
                    binding: a_mac,
                    ..ca
                }
            )?
            .relation(),
            expected
        );
    }
    Ok(())
}

fn invalid_scope_cases(
    scope: ArpScope,
    before: StateRecordClaim,
    bad_run: RunId,
) -> TestResult<[(StateRecordClaim, ArpSnapshotError); 10]> {
    Ok([
        (
            StateRecordClaim {
                run_id: bad_run,
                ..before
            },
            ArpSnapshotError::RunMismatch,
        ),
        (
            StateRecordClaim {
                observer: scope.sender().id(),
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                observer: scope.subject().id(),
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                interface: InterfaceBindingRequest::new(1, 1, 9, 1)?,
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                interface: InterfaceBindingRequest::new(2, 1, 1, 1)?,
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                interface: InterfaceBindingRequest::new(1, 2, 1, 1)?,
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                interface: InterfaceBindingRequest::new(1, 1, 1, 105)?,
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                subject: AgentId::new([0x55; 16])?,
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                subject: scope.sender().id(),
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
        (
            StateRecordClaim {
                address: Ipv4Addr::new(192, 0, 2, 99).into(),
                ..before
            },
            ArpSnapshotError::ScopeMismatch,
        ),
    ])
}

#[test]
fn scope_and_clock_validation() -> TestResult {
    let scope = fixture::conflict()?;
    let (before, after) = claims(scope)?;
    let bad_run = RunId::from_recorded([0x54; 16])?;

    for (invalid, expected) in invalid_scope_cases(scope, before, bad_run)? {
        assert_error(scope, invalid, after, expected)?;
        assert_error(
            scope,
            before,
            StateRecordClaim {
                observed_at: after.observed_at,
                ..invalid
            },
            expected,
        )?;
    }
    assert_error(
        scope,
        StateRecordClaim {
            run_id: bad_run,
            ..before
        },
        StateRecordClaim {
            run_id: bad_run,
            ..after
        },
        ArpSnapshotError::RunMismatch,
    )?;

    for (stamp, expected) in [
        (
            ClockStamp::new(ClockDomainId::new([0x42; 16])?, 20)?,
            ArpSnapshotError::ClockDomainMismatch,
        ),
        (before.observed_at, ArpSnapshotError::InvalidTimeOrder),
        (
            ClockStamp::new(before.observed_at.domain(), 9)?,
            ArpSnapshotError::InvalidTimeOrder,
        ),
    ] {
        assert_error(
            scope,
            before,
            StateRecordClaim {
                observed_at: stamp,
                ..after
            },
            expected,
        )?;
    }
    Ok(())
}

#[test]
fn source_quality_and_references() -> TestResult {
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
        for (q_before, q_after) in [(quality, clean()), (clean(), quality)] {
            assert_eq!(
                ModeledArpSnapshots::new(
                    fixture::run_id()?,
                    scope,
                    resolve(before, q_before)?,
                    resolve(after, q_after)?
                ),
                Err(ArpSnapshotError::IncompleteSource)
            );
        }
    }

    let source = StateSource::from_records(clean(), &[before, after])?;
    let (before_ref, after_ref) = (
        StateRecordReference::new(source.source(), 1)?,
        StateRecordReference::new(source.source(), 2)?,
    );
    let obs = ModeledArpSnapshots::new(
        fixture::run_id()?,
        scope,
        source.resolve(before_ref)?,
        source.resolve(after_ref)?,
    )?;
    assert_eq!(
        (obs.before().reference(), obs.after().reference()),
        (before_ref, after_ref)
    );
    assert_eq!(
        (obs.before().record(), obs.after().record(), obs.scope()),
        (before, after, scope)
    );

    let mut changed = source.bytes().to_vec();
    *changed.last_mut().ok_or("missing source bytes")? ^= 1;
    assert_eq!(
        StateSource::from_bytes(&changed)?.resolve(after_ref),
        Err(StateSourceError::SourceMismatch)
    );
    assert_eq!(
        source.resolve(StateRecordReference::new(source.source(), 3)?),
        Err(StateSourceError::RecordOutOfBounds)
    );
    assert_eq!(
        source.resolve(StateRecordReference::new(
            EvidenceSourceId::from_bytes([9; 32]),
            1
        )?),
        Err(StateSourceError::SourceMismatch)
    );
    Ok(())
}

#[test]
fn arp_snapshot_error_display_and_source() {
    for (error, expected) in [
        (
            ArpSnapshotError::RunMismatch,
            "state record run does not match",
        ),
        (
            ArpSnapshotError::ScopeMismatch,
            "state record does not match the ARP scope",
        ),
        (
            ArpSnapshotError::IncompleteSource,
            "state source is incomplete or lossy",
        ),
        (
            ArpSnapshotError::ClockDomainMismatch,
            "state record clock domains do not match",
        ),
        (
            ArpSnapshotError::InvalidTimeOrder,
            "state records are not strictly ordered",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
        assert!(Error::source(&error).is_none());
    }
}
