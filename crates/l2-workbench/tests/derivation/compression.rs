use super::support::{TestResult, gzip, recipe, run_step, step_status, zlib};
use l2_workbench::derivation::{
    DerivationLimits, DerivationStatus, MAX_OUTPUT_BYTES, Operation, StepFailure, StepStatus,
    run_with_limits,
};

const PLAINTEXT: &[u8] = b"bounded compression fixture with repeated values";

#[test]
fn gzip_zlib_decode_complete_streams() -> TestResult {
    for (encoded, op) in [
        (gzip(PLAINTEXT)?, Operation::GzipDecompress {}),
        (zlib(PLAINTEXT)?, Operation::ZlibDecompress {}),
    ] {
        let report = run_step(&encoded, op)?;
        assert_eq!(report.status, DerivationStatus::Completed);
        assert_eq!(report.output, PLAINTEXT);
    }
    Ok(())
}

#[test]
fn decompression_malformed_truncated_trailing_streams() -> TestResult {
    let mut trunc_gz = gzip(PLAINTEXT)?;
    trunc_gz.pop().ok_or("compressed stream is empty")?;
    let mut trunc_zl = zlib(PLAINTEXT)?;
    trunc_zl.pop().ok_or("compressed stream is empty")?;
    let mut trail_gz = gzip(PLAINTEXT)?;
    trail_gz.extend_from_slice(&[0; 8192]);
    let mut trail_zl = zlib(PLAINTEXT)?;
    trail_zl.extend_from_slice(&[0; 8192]);

    for (input, op) in [
        (b"not gzip".as_slice(), Operation::GzipDecompress {}),
        (&trunc_gz, Operation::GzipDecompress {}),
        (&trunc_zl, Operation::ZlibDecompress {}),
        (&trail_gz, Operation::GzipDecompress {}),
        (&trail_zl, Operation::ZlibDecompress {}),
    ] {
        let report = run_step(input, op)?;
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        assert_eq!(report.output, input);
        assert!(matches!(
            step_status(&report, 0),
            Some(StepStatus::Failed { .. })
        ));
    }
    Ok(())
}

#[test]
fn gzip_members_share_one_output_and_work_budget() -> TestResult {
    let input = [gzip(b"north\n")?, gzip(b"")?, gzip(b"south\n")?].concat();
    let recipe = recipe(vec![Operation::GzipDecompress {}]);
    let expected = b"north\nsouth\n";
    let work = input.len() + expected.len();
    let limits = DerivationLimits {
        max_work_bytes: work,
        max_output_bytes: expected.len(),
        ..DerivationLimits::default()
    };
    let report = run_with_limits(&input, &recipe, limits)?;
    assert_eq!(report.status, DerivationStatus::Completed);
    assert_eq!(report.output, expected);
    assert_eq!(report.work_bytes, work);
    assert_eq!(report.intermediate_bytes, expected.len());
    for (restricted, error) in [
        (
            DerivationLimits {
                max_output_bytes: 11,
                ..limits
            },
            StepFailure::OutputLimitExceeded { limit: 11 },
        ),
        (
            DerivationLimits {
                max_work_bytes: work - 1,
                ..limits
            },
            StepFailure::WorkBudgetExceeded { limit: work - 1 },
        ),
    ] {
        let failed = run_with_limits(&input, &recipe, restricted)?;
        assert_eq!(step_status(&failed, 0), Some(&StepStatus::Failed { error }));
        assert_eq!(failed.output, input);
        assert_eq!(failed.work_bytes, input.len() + 11);
    }
    Ok(())
}

#[test]
fn gzip_members_reject_invalid_late_data_without_a_decoded_prefix() -> TestResult {
    let first = gzip(b"north\n")?;
    let second = gzip(b"south\n")?;
    let mut bad_crc = second.clone();
    let mut bad_size = second.clone();
    *bad_crc.get_mut(second.len() - 8).ok_or("missing CRC")? ^= 1;
    *bad_size.last_mut().ok_or("missing size")? ^= 1;
    let mut truncated = second.clone();
    truncated.pop();
    for tail in [bad_crc, bad_size, truncated] {
        let input = [first.as_slice(), &tail].concat();
        let failed = run_step(&input, Operation::GzipDecompress {})?;
        assert_eq!(failed.status, DerivationStatus::Failed { step_index: 0 });
        assert_eq!(failed.output, input);
        assert_eq!(failed.work_bytes, input.len() + 12);
        let step = failed.steps.first().ok_or("missing failed step")?;
        assert_eq!(
            step.status,
            StepStatus::Failed {
                error: StepFailure::InvalidCompressedStream
            }
        );
        assert_eq!(
            (step.output_sha256.as_ref(), step.output_length),
            (None, None)
        );
    }
    let junk = [first.as_slice(), &second, b"junk"].concat();
    let report = run_step(&junk, Operation::GzipDecompress {})?;
    assert_eq!(report.output, junk);
    assert_eq!(report.work_bytes, junk.len() + 12);
    assert_eq!(
        step_status(&report, 0),
        Some(&StepStatus::Failed {
            error: StepFailure::TrailingCompressedData
        })
    );
    Ok(())
}

#[test]
fn decompression_output_limit_boundaries() -> TestResult {
    let exact = vec![0_u8; MAX_OUTPUT_BYTES];
    let ok = run_step(&gzip(&exact)?, Operation::GzipDecompress {})?;
    assert_eq!(ok.status, DerivationStatus::Completed);
    assert_eq!(ok.output, exact);

    let over = gzip(&vec![0_u8; MAX_OUTPUT_BYTES + 1])?;
    let fail = run_step(&over, Operation::GzipDecompress {})?;
    assert_eq!(fail.status, DerivationStatus::Failed { step_index: 0 });
    assert!(fail.output.len() <= MAX_OUTPUT_BYTES);
    assert_eq!(fail.output, over);
    Ok(())
}
