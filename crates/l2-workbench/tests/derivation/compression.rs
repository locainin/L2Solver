use super::support::{TestResult, gzip, run_step, step_status, zlib};
use l2_workbench::derivation::{DerivationStatus, MAX_OUTPUT_BYTES, Operation, StepStatus};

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
    let mut multi_gz = gzip(PLAINTEXT)?;
    multi_gz.extend_from_slice(&gzip(PLAINTEXT)?);

    for (input, op) in [
        (b"not gzip".as_slice(), Operation::GzipDecompress {}),
        (&trunc_gz, Operation::GzipDecompress {}),
        (&trunc_zl, Operation::ZlibDecompress {}),
        (&trail_gz, Operation::GzipDecompress {}),
        (&trail_zl, Operation::ZlibDecompress {}),
        (&multi_gz, Operation::GzipDecompress {}),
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
