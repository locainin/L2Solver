use super::{message_context, message_role, message_with_first};
use l2_workbench::protocol::{
    ByteRange, Direction, MessageFamilyLimits, MessageFamilyReport, MessageSample,
    discover_message_families,
};
use l2solver_fuzz::support::{byte_at, fail, require};

const FAMILY_SAMPLE_IDS: [u64; 8] = [101, 102, 103, 104, 105, 106, 107, 108];

pub(super) fn exercise(input: &[u8]) {
    let first_value = byte_at(input, 0);
    let second_value = first_value.wrapping_add(1);
    let heldout_value = first_value.wrapping_add(2);
    let source = format!("family-source-{:02x}", byte_at(input, 2));
    let scope = format!("family-scope-{:02x}", byte_at(input, 3));
    let other_source = format!("family-other-{:02x}", byte_at(input, 4));

    // Two values recur in distinct training sessions; holdout includes one seen and one unseen value
    let message_bytes = [
        message_with_first(first_value, message_length(input, 0), input, 7),
        message_with_first(first_value, message_length(input, 1), input, 8),
        message_with_first(second_value, message_length(input, 2), input, 9),
        message_with_first(second_value, message_length(input, 3), input, 10),
        message_with_first(first_value, message_length(input, 4), input, 11),
        message_with_first(heldout_value, message_length(input, 5), input, 12),
        message_with_first(first_value, message_length(input, 6), input, 13),
        message_with_first(first_value, message_length(input, 7), input, 14),
    ];
    let mut samples = Vec::with_capacity(message_bytes.len());
    for (index, bytes) in message_bytes.iter().enumerate() {
        let sample = FAMILY_SAMPLE_IDS
            .get(index)
            .copied()
            .unwrap_or_else(|| fail());
        let session = 100 + u64::try_from(index).unwrap_or_else(|_| fail());
        let context = match index {
            6 => message_context(&other_source, &scope, session, Direction::FirstToSecond),
            7 => message_context(&source, &scope, session, Direction::SecondToFirst),
            _ => message_context(&source, &scope, session, Direction::FirstToSecond),
        };
        samples.push(MessageSample {
            sample,
            role: message_role(byte_at(input, index + 8)),
            bytes,
            context: Some(context),
        });
    }

    let limits = MessageFamilyLimits {
        max_samples: 16,
        max_message_bytes: 16,
        max_total_bytes: 128,
        max_selector_offset: 0,
        max_selector_width: 1,
        max_candidate_ranges: 16,
        max_selectors: 8,
        max_families_per_selector: 4,
        max_work_units: 8_192,
        max_report_bytes: 65_536,
        ..MessageFamilyLimits::default()
    };
    let Ok(report) = discover_message_families(&samples, &[101, 102, 103, 104], limits) else {
        fail();
    };
    check_message_family_report(
        &report,
        &samples,
        &source,
        &scope,
        first_value,
        second_value,
        heldout_value,
    );
}

fn check_message_family_report(
    report: &MessageFamilyReport,
    samples: &[MessageSample<'_>],
    source: &str,
    scope: &str,
    first_value: u8,
    second_value: u8,
    heldout_value: u8,
) {
    require(report.samples_seen == samples.len());
    require(report.training_samples == 4);
    require(report.heldout_samples == 4);

    let main_selector = report
        .selectors
        .iter()
        .find(|selector| {
            selector.range == (ByteRange { start: 0, end: 1 })
                && selector.cohort.source == source
                && selector.cohort.scope == scope
                && selector.cohort.direction == Direction::FirstToSecond
        })
        .unwrap_or_else(|| fail());
    let mut retained_first = false;
    let mut retained_second = false;
    for family in &main_selector.families {
        require(family.value.len() == 1);
        let Some(value) = family.value.first().copied() else {
            fail();
        };
        require(value != heldout_value);
        retained_first |= value == first_value;
        retained_second |= value == second_value;
        require(family.training_sessions.len() >= 2);
        require(
            family
                .training_samples
                .iter()
                .all(|sample| [101, 102, 103, 104].contains(sample)),
        );
        require(
            family
                .heldout_samples
                .iter()
                .all(|sample| [105, 106, 107, 108].contains(sample)),
        );
    }
    require(retained_first);
    require(retained_second);

    // A matching held-out value reuses training evidence; a new value stays unassigned
    let first_family = main_selector
        .families
        .iter()
        .find(|family| family.value.len() == 1 && family.value.first() == Some(&first_value))
        .unwrap_or_else(|| fail());
    require(first_family.heldout_samples.contains(&105));
    require(main_selector.unassigned.iter().any(|observation| {
        observation.sample == 106
            && observation.reason.as_str() == "unseen_value"
            && observation
                .value
                .as_ref()
                .is_some_and(|value| value.len() == 1 && value.first() == Some(&heldout_value))
    }));

    // Invalid limits remain an error and do not create unsupported family values
    let invalid_limits = MessageFamilyLimits {
        max_samples: 0,
        ..MessageFamilyLimits::default()
    };
    require(discover_message_families(samples, &[101, 102, 103, 104], invalid_limits).is_err());
}

fn message_length(input: &[u8], index: usize) -> usize {
    1 + usize::from(byte_at(input, index + 16) % 8)
}
