use std::error::Error;

use wifi_discovery::{ObservationStatus, Survey, SurveyError, SurveyLimits};
pub use wifi_lab::LabError;
use wifi_lab::{
    CaptureAccounting, CaptureInput, CaptureReport, ChannelDwell, CoverageInput, DwellWindow,
    LabLimits, LinkType, LossReason, RadioAccounting, RawCapture, VirtualAir, VirtualRadio,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type WindowSpec = (u64, u64, u16);

fn ieee(bytes: &[u8]) -> CaptureInput {
    CaptureInput::ieee80211(bytes)
}

fn tuned_radio(id: u16, windows: &[WindowSpec]) -> TestResult<VirtualRadio> {
    let mut radio = VirtualRadio::new(id);
    for &(start, end, freq) in windows {
        radio.tune(start, end, freq)?;
    }
    Ok(radio)
}

fn build_air(
    limits: Option<LabLimits>,
    radios: &[(u16, &[WindowSpec])],
    records: &[(u64, u16, CaptureInput)],
) -> TestResult<VirtualAir> {
    let mut air = match limits {
        Some(limits) => VirtualAir::with_limits(limits)?,
        None => VirtualAir::new(),
    };
    for &(id, windows) in radios {
        air.add_radio(tuned_radio(id, windows)?)?;
    }
    for (ts, freq, input) in records {
        air.add_record(RawCapture::new(*ts, *freq, input.clone()))?;
    }
    Ok(air)
}

fn run_air(
    radios: &[(u16, &[WindowSpec])],
    records: &[(u64, u16, CaptureInput)],
) -> TestResult<CaptureReport> {
    Ok(build_air(None, radios, records)?.run()?)
}

const fn accounting_summary(a: CaptureAccounting) -> (u64, u64, u64, u64, u64) {
    (
        a.offered_records(),
        a.captured_records(),
        a.lost_records(),
        a.observation_count(),
        a.observed_bytes(),
    )
}

const fn radio_summary(s: &RadioAccounting) -> (u16, u64, u64, u64, u64, u64) {
    (
        s.radio_id(),
        s.scheduled_ns(),
        s.tuned_ns(),
        s.captured_records(),
        s.missed_records(),
        s.observation_count(),
    )
}

fn cov_summary(c: &CoverageInput) -> (u64, u64, u16) {
    (
        c.total_scheduled_ns(),
        c.dwell_ns(),
        c.coverage_basis_points(),
    )
}

pub mod limits_model {
    include!("../src/limits.rs");

    #[test]
    fn invalid_lab_limits() {
        let limits = LabLimits {
            radios: 0,
            windows: 1,
            records: 1,
            frame_bytes: 1,
            channels: 1,
            input_bytes: 1,
            observations: 1,
            observed_bytes: 1,
        };
        assert!(limits.validate().is_err());
    }
}

#[test]
fn radio_records_windows_and_frame_budgets() -> TestResult {
    let mut air = VirtualAir::with_limits(LabLimits::new(1, 2, 2, 32, 2)?)?;
    air.add_radio(VirtualRadio::new(1))?;
    assert_eq!(
        air.add_radio(VirtualRadio::new(2)),
        Err(LabError::RadioLimit { maximum: 1 })
    );
    air.add_record(RawCapture::new(0, 2_412, ieee(&[1])))?;
    air.add_record(RawCapture::new(1, 2_437, CaptureInput::radiotap([2])))?;
    assert_eq!(
        air.add_record(RawCapture::new(2, 2_462, ieee(&[3]))),
        Err(LabError::RecordLimit { maximum: 2 })
    );
    assert_eq!(air.records().len(), 2);

    let mut win_air = VirtualAir::with_limits(LabLimits::new(2, 1, 4, 32, 1)?)?;
    let radio = tuned_radio(4, &[(0, 1, 2_412), (1, 2, 2_437)])?;
    assert_eq!(
        win_air.add_radio(radio),
        Err(LabError::WindowLimit { maximum: 1 })
    );
    assert_eq!(win_air.radios(), []);

    let mut frame_air = VirtualAir::with_limits(LabLimits::new(1, 1, 1, 2, 1)?)?;
    assert_eq!(
        frame_air.add_record(RawCapture::new(0, 2_412, ieee(&[1, 2, 3]))),
        Err(LabError::FrameTooLarge {
            maximum: 2,
            actual: 3
        })
    );
    assert_eq!(
        frame_air.add_record(RawCapture::new(1, 2_412, ieee(&[1, 2]))),
        Ok(0)
    );
    assert_eq!(frame_air.records().len(), 1);
    Ok(())
}

#[test]
fn invalid_runtime_and_storage_limits_are_rejected() -> TestResult {
    let max_obs = wifi_lab::MAX_OBSERVATIONS;
    let err = |field, value, maximum| {
        Err(LabError::InvalidLimit {
            field,
            value,
            maximum,
        })
    };
    assert_eq!(
        LabLimits::new(0, 1, 1, 1, 1),
        err("radios", 0, wifi_lab::MAX_RADIOS)
    );
    assert!(
        LabLimits::new(
            wifi_lab::MAX_RADIOS,
            wifi_lab::MAX_WINDOWS,
            wifi_lab::MAX_RECORDS,
            wifi_lab::MAX_FRAME_BYTES,
            wifi_lab::MAX_CHANNELS,
        )
        .is_ok()
    );
    let base = LabLimits::new(1, 1, 1, 1, 1)?;
    assert_eq!(
        base.with_storage_limits(0, 1, 1),
        err("input bytes", 0, wifi_lab::MAX_INPUT_BYTES)
    );
    assert_eq!(
        base.with_storage_limits(1, max_obs + 1, 1),
        err("observations", max_obs + 1, max_obs)
    );
    Ok(())
}

#[test]
fn storage_observation_and_byte_budgets_bounded() -> TestResult {
    let limits = LabLimits::new(1, 1, 2, 4, 1)?.with_storage_limits(3, 2, 8)?;
    let mut air = VirtualAir::with_limits(limits)?;
    air.add_capture(0, 2_412, ieee(&[1, 2]))?;
    assert_eq!(
        air.add_capture(1, 2_412, ieee(&[3, 4])),
        Err(LabError::InputByteLimit {
            maximum: 3,
            attempted: 4
        })
    );
    assert_eq!(air.records().len(), 1);
    air.add_capture(2, 2_412, ieee(&[3]))?;
    assert_eq!(air.records().len(), 2);

    let obs_err = LabError::ObservationLimit {
        maximum: 1,
        attempted: 2,
    };
    let byte_err = LabError::ObservedByteLimit {
        maximum: 3,
        attempted: 4,
    };
    for ((o_in, o_obs, o_b), (e_in, e_obs, e_b), expected) in [
        ((4, 1, 8), (4, 1, 8), obs_err),
        ((4, 2, 3), (4, 1, 2), byte_err),
    ] {
        let over = LabLimits::new(2, 2, 1, 4, 1)?.with_storage_limits(o_in, o_obs, o_b)?;
        let radios = [(1, &[(0, 2, 2_412)][..]), (2, &[(0, 2, 2_412)][..])];
        let cap = [(1, 2_412, ieee(&[1, 2]))];
        assert_eq!(build_air(Some(over), &radios, &cap)?.run(), Err(expected));

        let exact = LabLimits::new(1, 1, 1, 4, 1)?.with_storage_limits(e_in, e_obs, e_b)?;
        let one = [(1, &[(0, 2, 2_412)][..])];
        assert!(build_air(Some(exact), &one, &cap)?.run().is_ok());
    }
    Ok(())
}

#[test]
fn tuned_window_accounting_frames_and_losses() -> TestResult {
    let air = build_air(
        None,
        &[(1, &[(100, 200, 2_412)])],
        &[
            (99, 2_412, ieee(&[1, 2, 3])),
            (100, 2_412, ieee(&[4, 5])),
            (199, 2_412, ieee(&[6])),
            (200, 2_412, ieee(&[7])),
            (150, 2_437, ieee(&[8])),
        ],
    )?;
    assert_eq!(air.radios().len(), 1);
    assert!(air.radio(1).is_some() && air.radio(9).is_none());
    let report = air.run()?;
    assert_eq!((report.observations().len(), report.losses().len()), (2, 3));
    assert_eq!(accounting_summary(report.accounting()), (5, 2, 3, 2, 3));

    let first = report.observations().first().ok_or("missing first")?;
    let second = report.observations().get(1).ok_or("missing second")?;
    assert_eq!(
        (
            first.timestamp_ns(),
            second.timestamp_ns(),
            first.radio_id()
        ),
        (100, 199, 1)
    );
    assert_eq!((first.sequence(), first.frequency_mhz()), (1, 2_412));
    assert_eq!(
        (
            first.observation_context().sequence(),
            first.context().monotonic_ns()
        ),
        (1, Some(100))
    );
    assert_eq!(first.input().link_type(), LinkType::Ieee80211);
    assert_eq!(
        (first.input().bytes(), second.input().bytes()),
        ([4, 5].as_slice(), [6].as_slice())
    );

    for (reason, expected) in [
        (LossReason::OutsideDwell, (0, 99, 2_412)),
        (LossReason::FrequencyNotTuned, (4, 150, 2_437)),
    ] {
        let loss = report
            .losses()
            .iter()
            .find(|l| l.reason() == reason)
            .ok_or("missing loss")?;
        assert_eq!(
            (loss.sequence(), loss.timestamp_ns(), loss.frequency_mhz()),
            expected
        );
    }
    Ok(())
}

#[test]
fn ordering_empty_input_unregistered_and_multi_radio() -> TestResult {
    let tie = run_air(
        &[(20, &[(0, 10, 2_412)]), (2, &[(0, 10, 2_412)])],
        &[(5, 2_412, ieee(&[1])), (5, 2_412, ieee(&[2]))],
    )?;
    let order: Vec<_> = tie
        .observations()
        .iter()
        .map(|o| (o.radio_id(), o.sequence()))
        .collect();
    assert_eq!(order, vec![(2, 0), (20, 0), (2, 1), (20, 1)]);

    assert_eq!(CaptureInput::ieee80211([1, 2]).into_bytes(), vec![1, 2]);
    assert_eq!(CaptureInput::radiotap([3]).into_bytes(), vec![3]);
    let empty = run_air(
        &[(1, &[(0, 1, 2_412)])],
        &[(0, 2_412, CaptureInput::radiotap([]))],
    )?;
    let obs = empty.observations().first().ok_or("missing capture")?;
    assert_eq!(
        (obs.input().link_type(), obs.input().bytes()),
        (LinkType::Radiotap, [].as_slice())
    );

    let no_radio = run_air(&[], &[(5, 2_412, ieee(&[0x08, 0, 0, 0]))])?;
    assert_eq!(no_radio.observations(), []);
    let loss = no_radio.losses().first().ok_or("missing loss")?;
    assert_eq!(loss.reason(), LossReason::NoRadio);
    assert_eq!(accounting_summary(no_radio.accounting()), (1, 0, 1, 0, 0));

    let shared = run_air(
        &[(1, &[(0, 100, 2_412)]), (2, &[(50, 150, 2_412)])],
        &[(75, 2_412, ieee(&[0xaa, 0xbb]))],
    )?;
    assert_eq!(accounting_summary(shared.accounting()), (1, 1, 0, 2, 4));
    assert_eq!(shared.losses(), []);
    let stats: Vec<_> = shared
        .radio_accounting()
        .iter()
        .map(radio_summary)
        .collect();
    assert_eq!(stats, vec![(1, 100, 100, 1, 0, 1), (2, 100, 100, 1, 0, 1)]);

    let split = run_air(
        &[(4, &[(0, 10, 2_437)]), (9, &[(0, 10, 2_412)])],
        &[(5, 2_437, CaptureInput::radiotap([0, 0, 0, 0]))],
    )?;
    assert_eq!(
        (
            split.accounting().captured_records(),
            split.accounting().lost_records()
        ),
        (1, 0)
    );
    let idle = split
        .radio_accounting()
        .iter()
        .find(|i| i.radio_id() == 9)
        .ok_or("missing idle radio")?;
    assert_eq!(
        (
            idle.captured_records(),
            idle.missed_records(),
            idle.observation_count()
        ),
        (0, 1, 0)
    );
    Ok(())
}

#[test]
fn coverage_dwell_discovery_and_horizons() -> TestResult {
    let report = run_air(
        &[(11, &[(0, 400, 2_412), (400, 500, 2_437)])],
        &[(25, 2_412, ieee(&[0x08, 0, 0, 0]))],
    )?;
    assert_eq!(report.coverage_inputs().len(), 1);
    let input = report.coverage_inputs().first().ok_or("missing coverage")?;
    let chans: Vec<_> = input
        .channels()
        .iter()
        .map(|c| (c.frequency_mhz(), c.dwell_ns()))
        .collect();
    assert_eq!(
        (input.radio_id(), cov_summary(input)),
        (11, (500, 500, 10_000))
    );
    assert_eq!(chans, vec![(2_412, 400), (2_437, 100)]);

    let mut survey = Survey::new(SurveyLimits::default())?;
    report.apply_coverage_to(&mut survey)?;
    let applied = survey.channel_coverage(11)?;
    assert_eq!(
        (
            applied.total_scheduled_ns(),
            applied.observed_ns(),
            applied.channels().len()
        ),
        (500, 500, 2)
    );

    let direct = run_air(
        &[(5, &[(0, 10, 2_412)])],
        &[(2, 2_412, ieee(&[0x08, 0, 0, 0]))],
    )?;
    let frame = direct.observations().first().ok_or("missing capture")?;
    assert_eq!(
        survey.observe(frame.wireless_input(), frame.context()),
        ObservationStatus::Malformed
    );

    let empty_report = run_air(&[(1, &[])], &[])?;
    let empty = empty_report
        .coverage_inputs()
        .first()
        .ok_or("missing empty")?;
    assert_eq!(cov_summary(empty), (0, 0, 0));

    let mut radio = tuned_radio(8, &[(100, 300, 2_412)])?;
    assert_eq!(radio.set_scheduled_ns(200), Ok(()));
    assert_eq!(radio.scheduled_ns(), 200);
    assert_eq!(
        radio.set_scheduled_ns(199),
        Err(LabError::DwellExceedsSchedule {
            radio: 8,
            dwell_ns: 200,
            scheduled_ns: 199
        })
    );
    radio.set_scheduled_ns(400)?;
    assert_eq!(cov_summary(&radio.coverage_input()?), (400, 200, 5_000));
    Ok(())
}

#[test]
fn failed_coverage_applications_leave_survey_unchanged() -> TestResult {
    let input = CoverageInput::new(
        7,
        200,
        vec![ChannelDwell::new(2_412, 100), ChannelDwell::new(2_437, 100)],
    )?;
    let mut single = Survey::new(SurveyLimits::new(8, 8, 8, 1)?)?;
    assert_eq!(
        input.apply_to(&mut single),
        Err(SurveyError::ChannelLimit { maximum: 1 })
    );
    assert_eq!(
        single.channel_coverage(7),
        Err(SurveyError::UnknownRadio(7))
    );

    let report = run_air(&[(7, &[(0, 100, 2_412)]), (8, &[(0, 100, 2_437)])], &[])?;
    let mut multi = Survey::new(SurveyLimits::new(8, 8, 8, 1)?)?;
    assert_eq!(
        report.apply_coverage_to(&mut multi),
        Err(SurveyError::ChannelLimit { maximum: 1 })
    );
    for id in [7, 8] {
        assert_eq!(
            multi.channel_coverage(id),
            Err(SurveyError::UnknownRadio(id))
        );
    }
    Ok(())
}

#[test]
fn windows_validation_overflow_and_errors() -> TestResult {
    let mut radio = VirtualRadio::new(7);
    radio.add_window(DwellWindow::new(100, 200, 2_437)?)?;
    radio.add_window(DwellWindow::new(0, 100, 2_412)?)?;
    assert_eq!(radio.windows().len(), 2);
    let w0 = radio.windows().first().ok_or("missing w0")?;
    let w1 = radio.windows().get(1).ok_or("missing w1")?;
    assert_eq!(
        (
            w0.start_ns(),
            w0.end_ns(),
            w0.frequency_mhz(),
            w0.duration_ns()
        ),
        (0, 100, 2_412, 100)
    );
    assert!(w0.contains(0) && w0.contains(99) && !w0.contains(100));
    assert_eq!(
        (w1.start_ns(), w1.end_ns(), w1.duration_ns()),
        (100, 200, 100)
    );
    assert_eq!((radio.dwell_ns(), radio.scheduled_ns()), (200, 200));

    let mut r3 = VirtualRadio::new(3);
    r3.add_window(DwellWindow::new(10, 20, 2_412)?)?;
    let bad = [
        (
            20,
            10,
            2_412,
            LabError::WindowReversed {
                start_ns: 20,
                end_ns: 10,
            },
        ),
        (10, 10, 2_412, LabError::ZeroLengthWindow { at_ns: 10 }),
        (0, 10, 0, LabError::InvalidFrequency { frequency_mhz: 0 }),
    ];
    for (s, e, f, expected) in bad {
        assert_eq!(DwellWindow::new(s, e, f), Err(expected));
    }
    assert_eq!(
        r3.add_window(DwellWindow::new(15, 25, 2_437)?),
        Err(LabError::WindowOverlap {
            radio: 3,
            existing_start_ns: 10,
            existing_end_ns: 20,
            requested_start_ns: 15,
            requested_end_ns: 25,
        })
    );
    assert_eq!(r3.windows().len(), 1);

    assert_eq!(
        DwellWindow::for_duration(u64::MAX - 2, 3, 2_412),
        Err(LabError::TimeOverflow)
    );
    let mut r8 = VirtualRadio::new(8);
    r8.tune_for(10, 5, 2_412)?;
    assert_eq!(r8.windows().len(), 1);
    assert_eq!(r8.windows().first().ok_or("missing")?.end_ns(), 15);
    Ok(())
}

#[test]
fn window_limit_and_error_display() -> TestResult {
    let mut windows = Vec::with_capacity(wifi_lab::MAX_WINDOWS);
    for i in 0..wifi_lab::MAX_WINDOWS {
        let start = u64::try_from(i)?.saturating_mul(2);
        windows.push(DwellWindow::new(start, start + 1, 2_412)?);
    }
    let mut radio = VirtualRadio::from_windows(9, windows)?;
    let next = u64::try_from(wifi_lab::MAX_WINDOWS)?.saturating_mul(2);
    assert_eq!(
        radio.add_window(DwellWindow::new(next, next + 1, 2_412)?),
        Err(LabError::WindowLimit {
            maximum: wifi_lab::MAX_WINDOWS
        })
    );

    let displays = [
        (
            LabError::InvalidFrequency { frequency_mhz: 0 },
            "wireless frequency 0 MHz is invalid",
        ),
        (
            LabError::WindowReversed {
                start_ns: 20,
                end_ns: 10,
            },
            "wireless dwell window ends at 10 ns before it starts at 20 ns",
        ),
        (
            LabError::WindowOverlap {
                radio: 3,
                existing_start_ns: 10,
                existing_end_ns: 20,
                requested_start_ns: 15,
                requested_end_ns: 25,
            },
            "radio 3 dwell 15..25 ns overlaps 10..20 ns",
        ),
        (
            LabError::DwellExceedsSchedule {
                radio: 4,
                dwell_ns: 101,
                scheduled_ns: 100,
            },
            "radio 4 dwell 101 ns exceeds schedule 100 ns",
        ),
        (
            LabError::ArithmeticOverflow,
            "wireless lab arithmetic overflow",
        ),
    ];
    for (err, expected) in displays {
        assert_eq!(err.to_string(), expected);
    }
    Ok(())
}

#[test]
fn full_schedule_rejects_only_excess_dwell() -> TestResult {
    let mut radio = VirtualRadio::new(7);
    radio.set_scheduled_ns(10)?;
    radio.tune(4, 10, 2437)?;
    radio.tune(0, 4, 2412)?;
    assert_eq!(
        radio.tune(10, 11, 2412),
        Err(LabError::DwellExceedsSchedule {
            radio: 7,
            dwell_ns: 11,
            scheduled_ns: 10
        })
    );
    assert_eq!(
        radio.windows(),
        [
            DwellWindow::new(0, 4, 2412)?,
            DwellWindow::new(4, 10, 2437)?
        ]
    );
    Ok(())
}

#[test]
fn coverage_merges_repeated_frequencies_before_reporting() -> TestResult {
    let channel = ChannelDwell::new;
    let coverage = CoverageInput::new(
        2,
        12,
        vec![channel(2437, 2), channel(2412, 3), channel(2437, 4)],
    )?;
    assert_eq!(coverage.channels(), [channel(2412, 3), channel(2437, 6)]);
    assert_eq!(cov_summary(&coverage), (12, 9, 7500));
    for frequency in [2412, 2437] {
        assert_eq!(
            CoverageInput::new(
                2,
                u64::MAX,
                vec![channel(2412, u64::MAX), channel(frequency, 1)]
            ),
            Err(LabError::ArithmeticOverflow)
        );
    }
    Ok(())
}

#[test]
fn retuning_counts_revisits_and_excludes_idle_time() -> TestResult {
    let mut radio = tuned_radio(7, &[(7, 10, 2412), (2, 6, 2437), (0, 2, 2412)])?;
    radio.set_scheduled_ns(10)?;
    assert_eq!(
        radio.tune_for(6, 0, 2412),
        Err(LabError::ZeroLengthWindow { at_ns: 6 })
    );
    assert_eq!(
        radio.set_scheduled_ns(8),
        Err(LabError::DwellExceedsSchedule {
            radio: 7,
            dwell_ns: 9,
            scheduled_ns: 8,
        })
    );

    let mut air = VirtualAir::new();
    air.add_radio(radio)?;
    // Only the new channel owns the switch instant, and [6, 7) is idle
    air.add_capture(7, 2412, CaptureInput::radiotap([1, 2]))?;
    air.add_capture(2, 2412, ieee(&[3]))?;
    air.add_capture(2, 2437, ieee(&[4]))?;
    air.add_capture(6, 2437, ieee(&[5]))?;
    let report = air.run()?;
    let [coverage] = report.coverage_inputs() else {
        return Err("expected one coverage input".into());
    };
    assert_eq!(cov_summary(coverage), (10, 9, 9000));
    assert_eq!(
        coverage.channels(),
        [ChannelDwell::new(2412, 5), ChannelDwell::new(2437, 4)]
    );
    assert_eq!(accounting_summary(report.accounting()), (4, 2, 2, 2, 3));
    let [stats] = report.radio_accounting() else {
        return Err("expected one radio".into());
    };
    assert_eq!(radio_summary(stats), (7, 10, 9, 2, 2, 2));
    let [switch, revisit] = report.observations() else {
        return Err("expected two captures".into());
    };
    assert_eq!((switch.sequence(), revisit.sequence()), (2, 0));
    assert!(matches!(
        revisit.wireless_input(),
        wifi_discovery::WirelessInput::Radiotap([1, 2])
    ));
    let [old, idle] = report.losses() else {
        return Err("expected two losses".into());
    };
    assert_eq!(
        (old.sequence(), old.reason()),
        (1, LossReason::FrequencyNotTuned)
    );
    assert_eq!(
        (idle.sequence(), idle.reason()),
        (3, LossReason::OutsideDwell)
    );
    Ok(())
}

#[test]
fn rejected_radios_leave_room_for_a_shared_channel() -> TestResult {
    let limits = LabLimits::new(2, 2, 1, 32, 1)?;
    let mut air = VirtualAir::with_limits(limits)?;
    assert_eq!(air.limits(), limits);
    let first = tuned_radio(2, &[(0, 3, 2412)])?;
    air.add_radio(first.clone())?;
    assert_eq!(
        air.add_radio(VirtualRadio::new(2)),
        Err(LabError::DuplicateRadio { radio: 2 })
    );
    assert_eq!(
        air.add_radio(tuned_radio(1, &[(0, 3, 2437)])?),
        Err(LabError::ChannelLimit { maximum: 1 })
    );
    let second = tuned_radio(1, &[(3, 5, 2412)])?;
    air.add_radio(second.clone())?;
    assert_eq!(air.radios(), [second, first]);
    Ok(())
}

#[test]
fn coverage_checks_raw_count_frequency_and_total_dwell() -> TestResult {
    let maximum = wifi_lab::MAX_CHANNELS;
    let mut channels = vec![ChannelDwell::new(2412, 1); maximum];
    let horizon = u64::try_from(maximum)?;
    channels.push(ChannelDwell::new(2412, 1));
    assert_eq!(
        CoverageInput::new(3, horizon + 1, channels.clone()),
        Err(LabError::ChannelLimit { maximum })
    );
    channels.pop();
    let coverage = CoverageInput::new(3, horizon, channels)?;
    assert_eq!(coverage.channels(), [ChannelDwell::new(2412, horizon)]);
    assert_eq!(
        CoverageInput::new(
            3,
            2,
            vec![ChannelDwell::new(2412, 1), ChannelDwell::new(0, 1)]
        ),
        Err(LabError::InvalidFrequency { frequency_mhz: 0 })
    );
    assert_eq!(
        CoverageInput::new(
            3,
            2,
            vec![ChannelDwell::new(2412, 1), ChannelDwell::new(2437, 2)]
        ),
        Err(LabError::DwellExceedsSchedule {
            radio: 3,
            dwell_ns: 3,
            scheduled_ns: 2
        })
    );
    Ok(())
}
