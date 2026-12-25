use super::support;
use super::{TestResult, first_coverage, run_frames, run_tcp_with, udp_frag_hdr};
use l2_workbench::reconstruction::{Limits, Reconstructor};

#[test]
fn limits_accept_expanded_budgets_and_reject_zero() {
    let d = Limits::default();
    let expanded = Limits {
        frames: d.frames + 1,
        bytes: d.bytes + 1,
        units: d.units + 1,
        sessions: d.sessions + 1,
        datagrams: d.datagrams + 1,
        range_bytes: d.range_bytes + 1,
        range_observations: d.range_observations + 1,
        range_retained_bytes: d.range_retained_bytes + 1,
    };
    assert!(Reconstructor::with_limits(expanded).is_ok());
    assert!(Reconstructor::with_limits(Limits { bytes: 0, ..d }).is_err());
}

#[test]
fn large_operator_tcp_extent_and_observation_budget() -> TestResult {
    const EXTENT: usize = 1_100_000;
    let seq = 101_u32 + u32::try_from(EXTENT - 1)?;
    let report = run_tcp_with(
        Some(Limits {
            range_bytes: EXTENT + 1,
            ..Limits::default()
        }),
        &[(false, 100, 0x02, b""), (false, seq, 0x10, b"x")],
    )?;
    let cov = first_coverage(&report)?;
    assert_eq!(
        (cov.length, cov.observed_bytes, cov.missing_bytes),
        (EXTENT, 1, EXTENT - 1)
    );

    let max_obs = l2_workbench::tcp_range::MAX_OBSERVATIONS;
    let mut rec = Reconstructor::with_limits(Limits {
        range_observations: max_obs + 1,
        ..Limits::default()
    })?;
    rec.observe(1, &support::tcp(false, 100, 0x02, b"")?)?;
    for offset in 0..u32::try_from(max_obs)? {
        rec.observe(offset + 2, &support::tcp(false, 101 + offset, 0x10, b"X")?)?;
    }
    let report = rec.finish()?;
    let cov = first_coverage(&report)?;
    assert_eq!(
        (
            cov.observed_bytes,
            cov.omitted_observations,
            report.complete
        ),
        (max_obs, 0, true)
    );
    Ok(())
}

#[test]
fn rejected_tcp_and_fragment_ranges_report_extent_and_unmeasured_observations() -> TestResult {
    let lim = Limits {
        range_bytes: 1,
        ..Limits::default()
    };
    let tcp_rep = run_tcp_with(
        Some(lim),
        &[(false, 100, 0x02, b""), (false, 101, 0x10, b"payload")],
    )?;
    assert_eq!(
        (
            tcp_rep.omitted_ranges,
            tcp_rep.omitted_tcp_bytes,
            tcp_rep.omitted_tcp_observations,
            tcp_rep.unmeasured_omitted_ranges
        ),
        (1, 7, 0, 1)
    );

    let frag_rep = run_frames(
        Some(lim),
        &[udp_frag_hdr()?, support::fragment(1, b"abcdef")?],
    )?;
    assert_eq!(
        (
            frag_rep.omitted_ranges,
            frag_rep.omitted_fragment_bytes,
            frag_rep.omitted_fragment_observations,
            frag_rep.unmeasured_omitted_ranges
        ),
        (1, 14, 0, 1)
    );
    Ok(())
}
