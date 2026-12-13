use super::super::input::group_sessions;
use super::{
    RelationalRecordSample, RelationalTransformError, RelationalTransformLimits,
    build_selector_indexes, payload_locators, seed_locators, shared_selectors,
};
use crate::job::{Job, JobError};
use crate::protocol::{Direction, MessageContext};
use std::{cell::Cell, error::Error};

type TestResult = Result<(), Box<dyn Error>>;

fn samples() -> [RelationalRecordSample<'static>; 4] {
    static BYTES: [[u8; 4]; 4] = [
        [0x31, 0x15, 0x21, 0x32],
        [0x31, 0x26, 0x32, 0x43],
        [0x31, 0x37, 0x43, 0x54],
        [0x31, 0x48, 0x54, 0x65],
    ];
    let mut session = 0_u64;
    BYTES.each_ref().map(|bytes| {
        session += 1;
        RelationalRecordSample {
            sample: session,
            context: MessageContext {
                source: "preparation".to_owned(),
                scope: "independent sessions".to_owned(),
                session,
                direction: Direction::FirstToSecond,
            },
            session_order: session,
            bytes,
        }
    })
}

fn check_cancelled<T>(
    label: &str,
    run: impl FnOnce(
        &mut dyn FnMut() -> Result<(), RelationalTransformError>,
    ) -> Result<T, RelationalTransformError>,
) {
    let job = Job::new(label);
    let checks = Cell::new(0);
    let mut hook = || {
        checks.set(checks.get() + 1);
        if checks.get() == 2 {
            job.request_cancel();
        }
        job.check_cancelled().map_err(Into::into)
    };
    assert!(
        matches!(
            run(&mut hook),
            Err(RelationalTransformError::Job(JobError::Cancelled))
        ),
        "preparation must stop at the first requested cancellation"
    );
    assert_eq!(checks.get(), 2, "preparation continued after cancellation");
}

#[test]
fn preparation_stages_stop_promptly_on_cancellation() -> TestResult {
    let samples = samples();
    let limits = RelationalTransformLimits::default();

    // 1. Session grouping stops between messages
    check_cancelled("cancel session grouping", |mut hook| {
        group_sessions(&samples, limits, &mut hook)
    });

    // 2. Selector indexing stops inside one message
    let groups = group_sessions(&samples, limits, &mut || Ok(()))?;
    check_cancelled("cancel selector indexing", |mut hook| {
        build_selector_indexes(&samples, &groups, limits, &mut hook)
    });

    // 3. Common selector intersection stops between selectors
    let indexes = build_selector_indexes(&samples, &groups, limits, &mut || Ok(()))?;
    check_cancelled("cancel selector intersection", |mut hook| {
        shared_selectors(&indexes, &mut hook)
    });

    // 4. Seed and payload locator generation each stop inside one shared selector
    let selectors = shared_selectors(&indexes, &mut || Ok(()))?;
    assert_eq!(
        selectors.len(),
        1,
        "the control must use one shared selector"
    );
    check_cancelled("cancel seed locators", |mut hook| {
        seed_locators(&samples, &groups, &indexes, &selectors, limits, &mut hook)
    });
    check_cancelled("cancel payload locators", |mut hook| {
        payload_locators(
            &samples,
            &groups,
            &indexes,
            &selectors,
            limits,
            limits.max_locator_candidates,
            &mut hook,
        )
    });
    Ok(())
}
