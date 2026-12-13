use super::{
    Base64Alphabet, Base64Padding, Constraint, DerivationLimits, DerivationReport,
    DerivationStatus, Operation, Recipe, STREAM_WORKSPACE_BYTES, StepFailure, StepReport,
    StepStatus,
    execute::{AdmittedDerivationError, run_with_memory},
    run_with_limits,
};
use crate::job::{MemoryBudget, MemoryClass, MemoryError};
use flate2::{Compression, GzBuilder, write::GzEncoder, write::ZlibEncoder};
use std::{error::Error, io::Write};

type TestResult = Result<(), Box<dyn Error>>;

const fn recipe(steps: Vec<Operation>) -> Recipe {
    Recipe {
        steps,
        constraints: Vec::new(),
    }
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn zlib(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn generous_limits() -> DerivationLimits {
    DerivationLimits {
        max_output_bytes: 512 * 1024 * 1024,
        max_intermediate_bytes: 512 * 1024 * 1024,
        max_work_bytes: 1024 * 1024 * 1024,
        ..DerivationLimits::default()
    }
}

fn metadata_charge(step_count: usize) -> Result<u64, Box<dyn Error>> {
    let mut steps = Vec::new();
    if step_count == 2 {
        steps.push(Operation::Slice {
            start: 0,
            length: Some(0),
        });
    }
    steps.push(Operation::HexDecode {});
    let budget = MemoryBudget::new(16 * 1024);
    let mut memory = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = run_with_memory(b"", &recipe(steps), generous_limits(), &mut memory)?;
    assert_eq!(report.output.capacity(), 0);
    assert!(memory.bytes() > 0);
    Ok(memory.bytes())
}

fn report_heap_bytes(report: &DerivationReport) -> Result<u64, Box<dyn Error>> {
    let mut bytes = report.output.capacity()
        + report.input_sha256.capacity()
        + report.output_sha256.capacity()
        + report.steps.capacity() * std::mem::size_of::<StepReport>();
    for step in &report.steps {
        bytes += step.input_sha256.as_ref().map_or(0, String::capacity);
        bytes += step.output_sha256.as_ref().map_or(0, String::capacity);
    }
    Ok(u64::try_from(bytes)?)
}

fn assert_limit_denied(
    ceiling: u64,
    initial: u64,
    input: &[u8],
    steps: Vec<Operation>,
    limits: DerivationLimits,
) -> Result<(u64, u64), Box<dyn Error>> {
    let budget = MemoryBudget::new(ceiling);
    let mut memory = budget.try_reserve(MemoryClass::Executor, initial)?;
    let result = run_with_memory(input, &recipe(steps), limits, &mut memory);
    let (used, requested) = match result {
        Err(AdmittedDerivationError::Memory(MemoryError::Limit {
            used, requested, ..
        })) => (used, requested),
        other => return Err(format!("expected memory limit error, got {other:?}").into()),
    };
    assert_eq!(memory.bytes(), initial);
    assert_eq!(budget.snapshot()?.used_bytes, initial);
    Ok((used, requested))
}

#[test]
fn xor_and_direct_normalization_track_and_restore_leases() -> TestResult {
    let xor_ops = vec![Operation::XorRepeat {
        key: vec![0x73],
        offset: 0,
    }];
    let input: Vec<_> = b"one\r\n&amp; two".iter().map(|byte| byte ^ 0x73).collect();
    let budget = MemoryBudget::new(32 * 1024);
    let mut memory = budget.try_reserve(MemoryClass::Executor, 4)?;
    let report = run_with_memory(
        &input,
        &recipe(xor_ops.clone()),
        generous_limits(),
        &mut memory,
    )?;
    assert_eq!(report.output, b"one\r\n&amp; two");
    assert!(memory.bytes() >= 4 + report_heap_bytes(&report)?);
    drop(report);
    memory.try_resize(4)?;
    assert_limit_denied(5, 3, &input, xor_ops, generous_limits())?;

    // Cloned XOR key material is charged against the lease
    let big_key = vec![Operation::XorRepeat {
        key: vec![0x57; 4096],
        offset: 0,
    }];
    assert_limit_denied(
        metadata_charge(1)? + 1024,
        3,
        b"x",
        big_key,
        generous_limits(),
    )?;

    // Direct message normalization tracks output capacity and restores denied leases
    let norm_budget = MemoryBudget::new(128);
    let mut norm_mem = norm_budget.try_reserve(MemoryClass::Executor, 7)?;
    let output = super::normalize_message_with_memory(b"A\r\n&amp;", &mut norm_mem)?;
    assert_eq!(output, b"A\n&");
    assert!(norm_mem.bytes() >= 7 + u64::try_from(output.capacity())?);
    assert_eq!(norm_budget.snapshot()?.used_bytes, norm_mem.bytes());
    let limited = MemoryBudget::new(7);
    let mut denied = limited.try_reserve(MemoryClass::Executor, 5)?;
    assert!(super::normalize_message_with_memory(b"A\r\n&amp;", &mut denied).is_err());
    assert_eq!(denied.bytes(), 5);
    assert_eq!(limited.snapshot()?.used_bytes, 5);
    Ok(())
}

#[test]
fn source_copy_metadata_slice_overlap_and_base64_admission() -> TestResult {
    let (_, req) = assert_limit_denied(
        12,
        7,
        b"414243",
        vec![Operation::HexDecode {}],
        DerivationLimits::default(),
    )?;
    assert_eq!(req, 6);

    let (used, req) = assert_limit_denied(
        14,
        7,
        b"414243",
        vec![Operation::HexDecode {}],
        DerivationLimits::default(),
    )?;
    assert!(used >= 13 && req > 1);

    let input = b"xx41424344zz";
    let slice_hex = vec![
        Operation::Slice {
            start: 2,
            length: Some(8),
        },
        Operation::HexDecode {},
    ];
    let meta2 = metadata_charge(2)?;
    assert_limit_denied(
        5 + meta2 + 12 + 8 - 1,
        5,
        input,
        slice_hex.clone(),
        DerivationLimits::default(),
    )?;
    let budget = MemoryBudget::new(meta2 + 128);
    let mut memory = budget.try_reserve(MemoryClass::Executor, 5)?;
    let report = run_with_memory(
        input,
        &recipe(slice_hex),
        DerivationLimits::default(),
        &mut memory,
    )?;
    assert_eq!(report.output, b"ABCD");
    assert!(memory.bytes() >= 5 + report_heap_bytes(&report)?);
    assert!(budget.snapshot()?.peak_bytes >= 5 + meta2 + 12 + 8);
    drop(report);
    memory.try_resize(5)?;
    assert_eq!(budget.snapshot()?.used_bytes, 5);

    assert_limit_denied(
        2 + metadata_charge(1)? + 4 + 2,
        2,
        b"QQ==",
        vec![Operation::Base64Decode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        DerivationLimits::default(),
    )?;
    Ok(())
}

#[test]
fn decompression_workspace_and_growth_admission() -> TestResult {
    let meta1 = metadata_charge(1)?;
    for (input, op) in [
        (gzip(b"small result")?, Operation::GzipDecompress {}),
        (zlib(b"small result")?, Operation::ZlibDecompress {}),
    ] {
        let ceiling = 7 + meta1 + STREAM_WORKSPACE_BYTES + u64::try_from(input.len())? + 256;
        let budget = MemoryBudget::new(ceiling);
        let mut memory = budget.try_reserve(MemoryClass::Executor, 7)?;
        let report = run_with_memory(&input, &recipe(vec![op]), generous_limits(), &mut memory)?;
        assert_eq!(report.output, b"small result");
        assert!(memory.bytes() >= 7 + report_heap_bytes(&report)?);
        assert_eq!(budget.snapshot()?.used_bytes, memory.bytes());
        assert!(budget.snapshot()?.peak_bytes <= ceiling);
    }

    // Gzip workspace covers large optional header fields
    let mut encoder = GzBuilder::new()
        .extra(vec![b'e'; 65_535])
        .filename(vec![b'f'; 65_535])
        .comment(vec![b'c'; 65_535])
        .write(Vec::new(), Compression::default());
    encoder.write_all(b"data")?;
    let big_header = encoder.finish()?;
    let ceiling = meta1 + STREAM_WORKSPACE_BYTES + u64::try_from(big_header.len())? + 64;
    let budget = MemoryBudget::new(ceiling);
    let mut memory = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = run_with_memory(
        &big_header,
        &recipe(vec![Operation::GzipDecompress {}]),
        generous_limits(),
        &mut memory,
    )?;
    assert_eq!(report.output, b"data");
    assert!(memory.bytes() >= report_heap_bytes(&report)?);
    assert!(budget.snapshot()?.peak_bytes <= ceiling);
    Ok(())
}

#[test]
fn compressed_growth_and_sliced_output_denials_roll_back() -> TestResult {
    let expanded = vec![b'x'; 32 * 1024];
    let meta1 = metadata_charge(1)?;
    for (input, op) in [
        (gzip(&expanded)?, Operation::GzipDecompress {}),
        (zlib(&expanded)?, Operation::ZlibDecompress {}),
    ] {
        let input_bytes = u64::try_from(input.len())?;
        let base = 13 + meta1 + STREAM_WORKSPACE_BYTES + input_bytes;
        let (used, requested) = assert_limit_denied(
            base + 4096 + 8192 - 1,
            13,
            &input,
            vec![op],
            generous_limits(),
        )?;
        assert!(used > base && requested > 0);
    }

    let encoded = gzip(&vec![b'x'; 16 * 1024])?;
    let mut sliced = vec![b'!'; 512];
    sliced.extend_from_slice(&encoded);
    let ceiling =
        11 + metadata_charge(2)? + STREAM_WORKSPACE_BYTES + u64::try_from(encoded.len())? + 4095;
    assert_limit_denied(
        ceiling,
        11,
        &sliced,
        vec![
            Operation::Slice {
                start: 512,
                length: Some(encoded.len()),
            },
            Operation::GzipDecompress {},
        ],
        generous_limits(),
    )?;
    Ok(())
}

#[test]
fn step_failures_skips_and_unsupported_recipes_preserve_leases() -> TestResult {
    let meta2 = metadata_charge(2)?;
    let budget = MemoryBudget::new(meta2 + 128);
    let mut memory = budget.try_reserve(MemoryClass::Executor, 9)?;
    let failed = run_with_memory(
        b"xx41GG44yy",
        &recipe(vec![
            Operation::Slice {
                start: 2,
                length: Some(6),
            },
            Operation::HexDecode {},
        ]),
        DerivationLimits::default(),
        &mut memory,
    )?;
    assert_eq!(failed.status, DerivationStatus::Failed { step_index: 1 });
    assert_eq!(failed.output, b"41GG44");
    assert_eq!(
        failed.steps.get(1).map(|s| &s.status),
        Some(&StepStatus::Failed {
            error: StepFailure::InvalidHexDigit { offset: 2 }
        })
    );
    assert!(memory.bytes() >= 9 + report_heap_bytes(&failed)?);
    drop(failed);
    memory.try_resize(9)?;
    assert_eq!(budget.snapshot()?.used_bytes, 9);

    // Failed slice returns source and marks decoder skipped
    let b2 = MemoryBudget::new(meta2 + 64);
    let mut m2 = b2.try_reserve(MemoryClass::Executor, 4)?;
    let skipped = run_with_memory(
        b"4142",
        &recipe(vec![
            Operation::Slice {
                start: 9,
                length: None,
            },
            Operation::HexDecode {},
        ]),
        DerivationLimits::default(),
        &mut m2,
    )?;
    assert_eq!(skipped.output, b"4142");
    assert_eq!(skipped.status, DerivationStatus::Failed { step_index: 0 });
    assert!(matches!(
        skipped.steps.first().map(|s| &s.status),
        Some(StepStatus::Failed {
            error: StepFailure::SliceOutOfBounds { .. }
        })
    ));
    assert_eq!(
        skipped.steps.get(1).map(|s| &s.status),
        Some(&StepStatus::Skipped { after_step: 0 })
    );
    assert!(m2.bytes() >= 4 + report_heap_bytes(&skipped)?);

    // Unsupported operation and constraints do not change the lease
    let b3 = MemoryBudget::new(128);
    let mut m3 = b3.try_reserve(MemoryClass::Executor, 3)?;
    let mut constrained = recipe(vec![Operation::HexDecode {}]);
    constrained.constraints.push(Constraint::Utf8 {});
    for rec in [recipe(vec![Operation::Reverse {}]), constrained] {
        assert!(matches!(
            run_with_memory(b"4142", &rec, DerivationLimits::default(), &mut m3),
            Err(AdmittedDerivationError::UnsupportedOperation)
        ));
        assert_eq!(m3.bytes(), 3);
        assert_eq!(b3.snapshot()?.used_bytes, 3);
    }
    Ok(())
}

#[test]
fn trailing_compressed_and_legacy_runner_parity() -> TestResult {
    let mut gz_tail = gzip(b"decoded")?;
    gz_tail.extend_from_slice(b"tail");
    let mut zl_tail = zlib(b"decoded")?;
    zl_tail.extend_from_slice(b"tail");
    let ceiling = metadata_charge(1)? + STREAM_WORKSPACE_BYTES + 4096;

    for (input, op) in [
        (&gz_tail, Operation::GzipDecompress {}),
        (&zl_tail, Operation::ZlibDecompress {}),
    ] {
        let budget = MemoryBudget::new(ceiling);
        let mut memory = budget.try_reserve(MemoryClass::Executor, 0)?;
        let report = run_with_memory(input, &recipe(vec![op]), generous_limits(), &mut memory)?;
        assert_eq!(report.output, *input);
        assert_eq!(
            report.steps.first().map(|s| &s.status),
            Some(&StepStatus::Failed {
                error: StepFailure::TrailingCompressedData
            })
        );
        assert!(memory.bytes() >= report_heap_bytes(&report)?);
    }

    let b64 = Operation::Base64Decode {
        alphabet: Base64Alphabet::Standard,
        padding: Base64Padding::Required,
    };
    let cases = [
        (
            b"414243".to_vec(),
            Operation::HexDecode {},
            generous_limits(),
        ),
        (b"41GG".to_vec(), Operation::HexDecode {}, generous_limits()),
        (b"QQ==".to_vec(), b64.clone(), generous_limits()),
        (b"QQ".to_vec(), b64, generous_limits()),
        (gz_tail, Operation::GzipDecompress {}, generous_limits()),
        (zl_tail, Operation::ZlibDecompress {}, generous_limits()),
        (
            b"414243".to_vec(),
            Operation::HexDecode {},
            DerivationLimits {
                max_output_bytes: 2,
                ..DerivationLimits::default()
            },
        ),
        (
            b"414243".to_vec(),
            Operation::HexDecode {},
            DerivationLimits {
                max_work_bytes: 8,
                ..DerivationLimits::default()
            },
        ),
    ];
    for (input, op, limits) in cases {
        let rec = recipe(vec![op]);
        let expected = run_with_limits(&input, &rec, limits)?;
        let budget = MemoryBudget::new(ceiling);
        let mut memory = budget.try_reserve(MemoryClass::Executor, 0)?;
        let report = run_with_memory(&input, &rec, limits, &mut memory)?;
        assert_eq!(report, expected, "input {input:?}");
        assert!(memory.bytes() >= report_heap_bytes(&report)?);
    }
    Ok(())
}
