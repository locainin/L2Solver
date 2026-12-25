use crate::support::TestResult;
use l2_workbench::job::{
    HostCapacity, InputSize, ObjectLimitMode, ResourceLimits, ResourcePlan, ResourcePlanError,
    workspace_capacity,
};
use std::{num::NonZeroU64, time::Duration};

fn nz(value: u64) -> NonZeroU64 {
    assert_ne!(value, 0);
    NonZeroU64::new(value).unwrap_or(NonZeroU64::MIN)
}

const fn host() -> HostCapacity {
    HostCapacity {
        memory_bytes: 8_000,
        workspace_bytes: 10_000,
        tasks: 32,
        allocation_granule: NonZeroU64::MIN,
    }
}

fn limits() -> ResourceLimits {
    ResourceLimits {
        capture_bytes: nz(5_000),
        temporary_bytes: nz(4_500),
        object_bytes: nz(1_000),
        object_files: nz(10),
        child_memory_bytes: nz(4_000),
        child_swap_bytes: 0,
        child_tasks: nz(16),
        timeout: Duration::from_mins(2),
        tmpfs_bytes: nz(500),
        shm_bytes: nz(500),
    }
}

const fn input() -> InputSize {
    InputSize {
        capture_bytes: Some(2_000),
        keylog_bytes: 500,
    }
}

fn plan_with(
    cap: HostCapacity,
    inp: InputSize,
    req: ResourceLimits,
    ceiling: Option<ResourceLimits>,
    mode: ObjectLimitMode,
) -> Result<ResourcePlan, ResourcePlanError> {
    ResourcePlan::new(cap, inp, req, ceiling, mode)
}

#[test]
fn workspace_reserve_and_exact_budgets() -> TestResult {
    for (input_cap, expected) in [
        (0, 0),
        (1, 0),
        (7, 6),
        (8, 7),
        (9, 7),
        (80, 70),
        (u64::MAX, 16_140_901_064_495_857_663),
    ] {
        assert_eq!(workspace_capacity(input_cap), expected);
    }
    let plan = plan_with(host(), input(), limits(), None, ObjectLimitMode::Explicit)?;
    assert_eq!(*plan.limits(), limits());
    Ok(())
}

#[test]
fn runtime_representation_and_unbounded_limits_rejected() {
    for timeout in [
        Duration::from_nanos(1),
        Duration::from_secs(u64::MAX / 1_000_000 + 1),
    ] {
        let mut requested = limits();
        requested.timeout = timeout;
        assert_eq!(
            plan_with(host(), input(), requested, None, ObjectLimitMode::Explicit),
            Err(ResourcePlanError::InvalidLimit("timeout"))
        );
    }

    let updates: [fn(&mut ResourceLimits); 9] = [
        |limit| limit.capture_bytes = nz(u64::MAX),
        |limit| limit.temporary_bytes = nz(u64::MAX),
        |limit| limit.object_bytes = nz(u64::MAX),
        |limit| limit.object_files = nz(u64::MAX),
        |limit| limit.child_memory_bytes = nz(u64::MAX),
        |limit| limit.child_swap_bytes = u64::MAX,
        |limit| limit.child_tasks = nz(u64::MAX),
        |limit| limit.tmpfs_bytes = nz(u64::MAX),
        |limit| limit.shm_bytes = nz(u64::MAX),
    ];
    for update in updates {
        let mut invalid = limits();
        update(&mut invalid);
        assert!(matches!(
            plan_with(host(), input(), invalid, None, ObjectLimitMode::Automatic),
            Err(ResourcePlanError::InvalidLimit(_))
        ));
    }
    for timeout in [Duration::ZERO, Duration::MAX] {
        let mut invalid = limits();
        invalid.timeout = timeout;
        assert!(plan_with(host(), input(), invalid, None, ObjectLimitMode::Automatic).is_err());
    }

    let mut invalid = limits();
    invalid.capture_bytes = nz(l2_pcap::ABSOLUTE_MAX_INPUT_BYTES + 1);
    assert_eq!(
        plan_with(host(), input(), invalid, None, ObjectLimitMode::Automatic),
        Err(ResourcePlanError::LimitExceeded {
            resource: "capture bytes",
            requested: u128::from(l2_pcap::ABSOLUTE_MAX_INPUT_BYTES) + 1,
            maximum: u128::from(l2_pcap::ABSOLUTE_MAX_INPUT_BYTES),
        })
    );
}

#[test]
fn automatic_object_clamps_staged_storage_and_headroom() -> TestResult {
    // Clamped by storage side, then by memory side
    for (temp, tmpfs, shm) in [(4_500, 250, 250), (5_000, 500, 500)] {
        let mut requested = limits();
        requested.object_bytes = nz(1_200);
        requested.temporary_bytes = nz(temp);
        requested.tmpfs_bytes = nz(tmpfs);
        requested.shm_bytes = nz(shm);
        let plan = plan_with(host(), input(), requested, None, ObjectLimitMode::Automatic)?;
        assert_eq!(plan.limits().object_bytes, nz(1_000));
        assert_eq!(
            plan_with(host(), input(), requested, None, ObjectLimitMode::Explicit),
            Err(ResourcePlanError::LimitExceeded {
                resource: "object bytes",
                requested: 1_200,
                maximum: 1_000,
            })
        );
    }

    // One object copy fits, but private and staged copies coexist
    let mut staged = limits();
    staged.temporary_bytes = nz(4_000);
    assert_eq!(
        plan_with(host(), input(), staged, None, ObjectLimitMode::Explicit),
        Err(ResourcePlanError::LimitExceeded {
            resource: "object bytes",
            requested: 1_000,
            maximum: 750,
        })
    );
    assert_eq!(
        plan_with(host(), input(), staged, None, ObjectLimitMode::Automatic)?
            .limits()
            .object_bytes,
        nz(750)
    );

    // Zero object headroom fails even in Automatic mode
    let no_headroom: [fn(&mut ResourceLimits); 2] = [
        |r| r.temporary_bytes = nz(2_500),
        |r| {
            r.tmpfs_bytes = nz(1_000);
            r.shm_bytes = nz(1_000);
        },
    ];
    for update in no_headroom {
        let mut requested = limits();
        update(&mut requested);
        assert!(plan_with(host(), input(), requested, None, ObjectLimitMode::Automatic).is_err());
    }
    Ok(())
}

#[test]
fn admin_ceilings_and_raised_memory_ceiling() -> TestResult {
    let mut requested = limits();
    requested.object_bytes = nz(900);
    let mut ceiling = limits();
    ceiling.object_bytes = nz(800);
    assert_eq!(
        plan_with(
            host(),
            input(),
            requested,
            Some(ceiling),
            ObjectLimitMode::Automatic
        )?
        .limits()
        .object_bytes,
        nz(800)
    );
    assert!(
        plan_with(
            host(),
            input(),
            requested,
            Some(ceiling),
            ObjectLimitMode::Explicit
        )
        .is_err()
    );
    ceiling.object_bytes = nz(900);
    assert!(
        plan_with(
            host(),
            input(),
            requested,
            Some(ceiling),
            ObjectLimitMode::Explicit
        )
        .is_ok()
    );
    ceiling.child_tasks = nz(15);
    assert!(
        plan_with(
            host(),
            input(),
            requested,
            Some(ceiling),
            ObjectLimitMode::Automatic
        )
        .is_err()
    );

    // Raised memory ceiling accepted at exact match, rejected 1 byte below
    let mut raised = limits();
    raised.child_memory_bytes = nz(6_000);
    assert!(
        plan_with(
            host(),
            input(),
            raised,
            Some(raised),
            ObjectLimitMode::Explicit
        )
        .is_ok()
    );
    let mut below = raised;
    below.child_memory_bytes = nz(5_999);
    assert!(
        plan_with(
            host(),
            input(),
            raised,
            Some(below),
            ObjectLimitMode::Explicit
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn admin_ceiling_enforces_every_individual_field() {
    let tight_ceilings: [fn(&mut ResourceLimits); 8] = [
        |c| c.capture_bytes = nz(4_999),
        |c| c.temporary_bytes = nz(4_499),
        |c| c.object_files = nz(9),
        |c| c.child_memory_bytes = nz(3_999),
        |c| c.child_tasks = nz(15),
        |c| c.timeout = Duration::from_secs(119),
        |c| c.tmpfs_bytes = nz(499),
        |c| c.shm_bytes = nz(499),
    ];
    for tighten in tight_ceilings {
        let mut c = limits();
        tighten(&mut c);
        assert!(
            plan_with(
                host(),
                input(),
                limits(),
                Some(c),
                ObjectLimitMode::Explicit
            )
            .is_err()
        );
    }
    let mut swap = limits();
    swap.child_swap_bytes = 1;
    assert!(
        plan_with(
            host(),
            input(),
            swap,
            Some(limits()),
            ObjectLimitMode::Explicit
        )
        .is_err()
    );
}

#[test]
fn rejects_host_exhaustion_and_snapshot_overflow() {
    let exhausted_hosts: [fn(&mut HostCapacity); 3] = [
        |h| h.workspace_bytes = 3_999,
        |h| h.memory_bytes = 4_571,
        |h| h.tasks = 15,
    ];
    for constrain in exhausted_hosts {
        let mut constrained = host();
        constrain(&mut constrained);
        assert!(
            plan_with(
                constrained,
                input(),
                limits(),
                None,
                ObjectLimitMode::Explicit
            )
            .is_err()
        );
    }

    for (capture_bytes, keylog_bytes, mode) in [
        (Some(5_001), 500, ObjectLimitMode::Automatic),
        (Some(2_001), 500, ObjectLimitMode::Explicit),
        (Some(1), u64::MAX, ObjectLimitMode::Automatic),
        (None, 0, ObjectLimitMode::Automatic),
    ] {
        let inp = InputSize {
            capture_bytes,
            keylog_bytes,
        };
        assert!(plan_with(host(), inp, limits(), None, mode).is_err());
    }
    // An unknown stream fits when its complete logical capture cap fits
    let unknown = InputSize {
        capture_bytes: None,
        keylog_bytes: 0,
    };
    let mut small = limits();
    small.capture_bytes = nz(1_000);
    assert!(plan_with(host(), unknown, small, None, ObjectLimitMode::Explicit).is_ok());
}

#[test]
fn limits_json_and_tmpfs_granule_rounding() -> TestResult {
    let value = serde_json::to_value(limits())?;
    let decoded: ResourceLimits = serde_json::from_value(value.clone())?;
    assert_eq!(decoded, limits());
    let mut extra = value;
    extra
        .as_object_mut()
        .ok_or("limits must be an object")?
        .insert(String::from("unexpected"), serde_json::Value::Bool(true));
    assert!(serde_json::from_value::<ResourceLimits>(extra).is_err());

    let mut capacity = host();
    capacity.allocation_granule = nz(16);
    let mut requested = limits();
    requested.child_memory_bytes = nz(128);
    requested.tmpfs_bytes = nz(1);
    requested.shm_bytes = nz(1);
    requested.object_bytes = nz(17);
    assert_eq!(
        plan_with(
            capacity,
            input(),
            requested,
            None,
            ObjectLimitMode::Explicit
        )?
        .limits()
        .object_bytes,
        nz(17)
    );
    requested.object_bytes = nz(33);
    assert_eq!(
        plan_with(
            capacity,
            input(),
            requested,
            None,
            ObjectLimitMode::Automatic
        )?
        .limits()
        .object_bytes,
        nz(32)
    );
    assert_eq!(
        plan_with(
            capacity,
            input(),
            requested,
            None,
            ObjectLimitMode::Explicit
        ),
        Err(ResourcePlanError::LimitExceeded {
            resource: "object bytes",
            requested: 33,
            maximum: 32,
        })
    );

    // Logical object cap respects granule rounding under tight temporary storage
    let mut tight = requested;
    tight.temporary_bytes = nz(2_534);
    tight.object_bytes = nz(100);
    assert_eq!(
        plan_with(capacity, input(), tight, None, ObjectLimitMode::Automatic)?
            .limits()
            .object_bytes,
        nz(17)
    );

    // Tmpfs rounding overflow is rejected
    capacity.memory_bytes = u64::MAX;
    requested.tmpfs_bytes = nz(u64::MAX - 1);
    assert!(
        plan_with(
            capacity,
            input(),
            requested,
            None,
            ObjectLimitMode::Automatic
        )
        .is_err()
    );
    Ok(())
}
