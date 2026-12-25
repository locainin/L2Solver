use super::*;
use crate::job::{MemoryBudget, MemoryClass};
use std::error::Error;
use std::io::Cursor;

type TestResult = Result<(), Box<dyn Error>>;

const NO_ZIP_SCAN: ZipEndScanLimits = ZipEndScanLimits {
    max_scan_bytes: 0,
    max_candidates: 0,
};

fn minimal_png() -> Vec<u8> {
    let mut out = super::super::PNG_SIGNATURE.to_vec();
    let mut ihdr = [0_u8; 13];
    if let Some(slot) = ihdr.get_mut(3) {
        *slot = 1;
    }
    if let Some(slot) = ihdr.get_mut(7) {
        *slot = 1;
    }
    if let Some(slot) = ihdr.get_mut(8) {
        *slot = 8;
    }
    if let Some(slot) = ihdr.get_mut(9) {
        *slot = 2;
    }
    push_chunk(&mut out, *b"IHDR", &ihdr);
    push_chunk(&mut out, *b"IEND", &[]);
    out
}

fn push_chunk(out: &mut Vec<u8>, kind: [u8; 4], payload: &[u8]) {
    let len = u32::try_from(payload.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(payload);
    let mut crc = crc32fast::Hasher::new();
    crc.update(&kind);
    crc.update(payload);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
}

struct FailingAfterReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    fail_at: usize,
}

impl Read for FailingAfterReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.fail_at {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected read error",
            ));
        }
        let avail = (self.fail_at - self.pos).min(buf.len());
        let src = self
            .bytes
            .get(self.pos..self.pos + avail)
            .ok_or_else(|| io::Error::other("fixture out of range"))?;
        let dst = buf
            .get_mut(..avail)
            .ok_or_else(|| io::Error::other("buffer out of range"))?;
        dst.copy_from_slice(src);
        self.pos += avail;
        Ok(avail)
    }
}

#[test]
fn report_lease_rolls_back_on_error_after_retaining_artifact() -> TestResult {
    let png = minimal_png();
    // Place a valid PNG in the first full window, then fail reading the second window
    let mut source = vec![0_u8; 1024];
    source
        .get_mut(0..png.len())
        .ok_or("PNG exceeds fixture")?
        .copy_from_slice(&png);
    let mut opts = ArtifactAnalysisOptions::default();
    opts.limits.max_input_bytes = 512;
    opts.limits.max_total_output_bytes = 4096;
    opts.limits.max_total_work_bytes = 32_768;
    opts.limits.max_artifacts = 16;

    let budget = MemoryBudget::new(64 * 1024);
    let mut png_mem = budget.try_reserve(MemoryClass::Executor, 13)?;
    let mut report_mem = budget.try_reserve(MemoryClass::Executor, 29)?;
    let mut reader = FailingAfterReader {
        bytes: &source,
        pos: 0,
        fail_at: 600,
    };
    let err = analyze_artifacts_observing_zip_ends(
        &mut reader,
        source.len(),
        opts,
        None,
        false,
        NO_ZIP_SCAN,
        Some(StreamMemory {
            png_metadata: &mut png_mem,
            report: &mut report_mem,
        }),
    )
    .err()
    .ok_or("expected injected I/O failure")?;
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(
        (
            png_mem.bytes(),
            report_mem.bytes(),
            budget.snapshot()?.used_bytes
        ),
        (13, 29, 42)
    );
    // Peak confirms the PNG was retained and charged before rollback
    assert!(budget.snapshot()?.peak_bytes > 42);
    Ok(())
}

#[test]
fn final_rolling_window_does_not_double_scan_eof_suffix() -> TestResult {
    // step = 128, window_capacity = 256; test both step < len < 2*step and len == 2*step
    for source_len in [200_usize, 256] {
        let bytes = vec![0_u8; source_len];
        let mut opts = ArtifactAnalysisOptions::default();
        opts.limits.max_input_bytes = 256;
        opts.limits.max_total_output_bytes = 1024;
        // Exact single-pass work allowance: double-scanning would exhaust work and emit uncovered_range
        opts.limits.max_total_work_bytes = source_len;
        opts.limits.max_artifacts = 8;

        let report = analyze_artifacts_from_reader(&mut Cursor::new(&bytes), bytes.len(), opts)?;
        assert_eq!(report.work_bytes, source_len);
        assert!(report.omissions.iter().any(|omission| matches!(
            omission,
            AnalysisOmission::SourceRangeCoverage {
                uncovered_range: None,
                ..
            }
        )));
    }
    Ok(())
}
