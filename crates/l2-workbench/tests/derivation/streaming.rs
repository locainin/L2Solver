use super::support::{TestResult, base64_decode, gzip, zlib};
use l2_workbench::{
    derivation::{
        Base64Alphabet, Base64Padding, Operation, STREAM_WORKSPACE_BYTES, StepFailure, StreamInput,
        StreamLimits, StreamTransformError, stream_transform,
    },
    job::{MemoryBudget, MemoryClass, MemoryError},
};
use std::io::{self, Cursor, Read};

const fn limits() -> StreamLimits {
    StreamLimits {
        max_input_bytes: 1_000_000,
        max_output_bytes: 1_000_000,
        max_work_bytes: 2_000_000,
        max_expansion_ratio: 1000,
    }
}

const fn std_b64() -> Operation {
    base64_decode(Base64Alphabet::Standard, Base64Padding::Required)
}

const fn stream_ops() -> [Operation; 5] {
    [
        Operation::HexDecode {},
        std_b64(),
        Operation::GzipDecompress {},
        Operation::ZlibDecompress {},
        Operation::Slice {
            start: 0,
            length: None,
        },
    ]
}

struct ShortReader<'a>(Cursor<&'a [u8]>);

impl Read for ShortReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = buffer.len().min(3);
        self.0.read(
            buffer
                .get_mut(..count)
                .ok_or_else(|| io::Error::other("invalid short-read buffer"))?,
        )
    }
}

struct FailingReader(io::ErrorKind);

impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(self.0, "injected source failure"))
    }
}

struct PrefixThenError<'a>(Cursor<&'a [u8]>);

impl Read for PrefixThenError<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read(buffer)?;
        if read == 0 {
            return Err(io::Error::other("late source failure"));
        }
        Ok(read)
    }
}

struct InterruptOnce<'a> {
    data: Cursor<&'a [u8]>,
    interrupted: bool,
}

impl Read for InterruptOnce<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.data.read(buffer)
    }
}

fn run_stream<R: Read>(
    reader: &mut R,
    operation: &Operation,
    length: usize,
    sha256: &str,
    lim: StreamLimits,
) -> Result<Vec<u8>, StreamTransformError> {
    let mut output = Vec::new();
    stream_transform(
        reader,
        &mut output,
        operation,
        StreamInput { length, sha256 },
        lim,
        &MemoryBudget::new(u64::MAX),
    )?;
    Ok(output)
}

fn transform(
    input: &[u8],
    operation: &Operation,
    lim: StreamLimits,
) -> Result<Vec<u8>, StreamTransformError> {
    let mut output = Vec::new();
    let sha256 = l2_workbench::sha256(input);
    let receipt = stream_transform(
        &mut ShortReader(Cursor::new(input)),
        &mut output,
        operation,
        StreamInput {
            length: input.len(),
            sha256: &sha256,
        },
        lim,
        &MemoryBudget::new(u64::MAX),
    )?;
    assert_eq!(
        (receipt.input_length, receipt.output_length),
        (input.len(), output.len())
    );
    assert_eq!(receipt.input_sha256, sha256);
    assert_eq!(receipt.output_sha256, l2_workbench::sha256(&output));
    assert_eq!(receipt.work_bytes, input.len() + output.len() + 4);
    Ok(output)
}

#[test]
fn streaming_decoders_handle_short_reads_and_exact_terminal_groups() -> TestResult {
    let gz = gzip(b"compressed payload")?;
    let zl = zlib(b"compressed payload")?;
    for (input, op, expected) in [
        (
            b"41fF00".as_slice(),
            Operation::HexDecode {},
            b"A\xff\x00".as_slice(),
        ),
        (b"QUJDRA==", std_b64(), b"ABCD"),
        (
            b"-_8",
            base64_decode(Base64Alphabet::UrlSafe, Base64Padding::Forbidden),
            b"\xfb\xff",
        ),
        (
            b"prefix payload suffix",
            Operation::Slice {
                start: 7,
                length: Some(7),
            },
            b"payload",
        ),
        (&gz, Operation::GzipDecompress {}, b"compressed payload"),
        (&zl, Operation::ZlibDecompress {}, b"compressed payload"),
    ] {
        assert_eq!(transform(input, &op, limits())?, expected);
    }
    Ok(())
}

#[test]
fn gzip_members_stream_across_short_reads_and_enforce_aggregate_limits() -> TestResult {
    let op = Operation::GzipDecompress {};
    let mut input = [gzip(b"")?, gzip(b"north\n")?, gzip(b"south\n")?, gzip(b"")?].concat();
    let exact = StreamLimits {
        max_output_bytes: 12,
        max_work_bytes: input.len() + 12 + 4,
        ..limits()
    };
    assert_eq!(transform(&input, &op, exact)?, b"north\nsouth\n");
    let restricted = StreamLimits {
        max_work_bytes: exact.max_work_bytes - 1,
        ..exact
    };
    assert!(matches!(
        transform(&input, &op, restricted),
        Err(StreamTransformError::Step(
            StepFailure::WorkBudgetExceeded { .. }
        ))
    ));
    input.pop();
    assert!(matches!(
        transform(&input, &op, exact),
        Err(StreamTransformError::Step(
            StepFailure::InvalidCompressedStream
        ))
    ));
    Ok(())
}

#[test]
fn streaming_decoders_reject_corrupt_tails_and_compressed_errors() -> TestResult {
    let b64 = std_b64();
    for input in [b"QUJDRA=A".as_slice(), b"QUJDRA==AAAA", b"QUJ="] {
        assert!(matches!(
            transform(input, &b64, limits()),
            Err(StreamTransformError::Step(StepFailure::InvalidBase64))
        ));
    }
    assert!(matches!(
        transform(b"414", &Operation::HexDecode {}, limits()),
        Err(StreamTransformError::Step(
            StepFailure::InvalidHexLength { .. }
        ))
    ));
    assert!(matches!(
        transform(b"41fg", &Operation::HexDecode {}, limits()),
        Err(StreamTransformError::Step(StepFailure::InvalidHexDigit {
            offset: 3
        }))
    ));
    assert!(matches!(
        transform(b"not a gzip", &Operation::GzipDecompress {}, limits()),
        Err(StreamTransformError::Step(
            StepFailure::InvalidCompressedStream
        ))
    ));
    for (base, op) in [
        (gzip(b"payload")?, Operation::GzipDecompress {}),
        (zlib(b"payload")?, Operation::ZlibDecompress {}),
    ] {
        let mut trailing = base.clone();
        trailing.extend_from_slice(b"trailing");
        assert!(matches!(
            transform(&trailing, &op, limits()),
            Err(StreamTransformError::Step(
                StepFailure::TrailingCompressedData
            ))
        ));
        let mut truncated = base.clone();
        truncated.pop();
        let mut bad_crc = base;
        *bad_crc.last_mut().ok_or("compressed fixture is empty")? ^= 1;
        for corrupt in [truncated, bad_crc] {
            assert!(matches!(
                transform(&corrupt, &op, limits()),
                Err(StreamTransformError::Step(
                    StepFailure::InvalidCompressedStream
                ))
            ));
        }
    }
    Ok(())
}

#[test]
fn streaming_enforces_input_output_work_and_expansion_limits() -> TestResult {
    let op = Operation::HexDecode {};
    let input = b"41424344";
    assert!(matches!(
        transform(
            input,
            &op,
            StreamLimits {
                max_input_bytes: 7,
                ..limits()
            }
        ),
        Err(StreamTransformError::InputLimit { .. })
    ));
    assert!(matches!(
        transform(
            input,
            &op,
            StreamLimits {
                max_output_bytes: 3,
                ..limits()
            }
        ),
        Err(StreamTransformError::Step(
            StepFailure::OutputLimitExceeded { .. }
        ))
    ));
    assert!(matches!(
        transform(
            input,
            &op,
            StreamLimits {
                max_work_bytes: 11,
                ..limits()
            }
        ),
        Err(StreamTransformError::Step(
            StepFailure::WorkBudgetExceeded { .. }
        ))
    ));
    let compressed = gzip(&[0; 4096])?;
    assert!(matches!(
        transform(
            &compressed,
            &Operation::GzipDecompress {},
            StreamLimits {
                max_expansion_ratio: 2,
                ..limits()
            },
        ),
        Err(StreamTransformError::ExpansionLimit { .. })
    ));
    // Work budget reserves bounded probes before reading
    let result = run_stream(
        &mut FailingReader(io::ErrorKind::Other),
        &std_b64(),
        4,
        "unused",
        StreamLimits {
            max_work_bytes: 7,
            ..limits()
        },
    );
    assert!(matches!(
        result,
        Err(StreamTransformError::Step(
            StepFailure::WorkBudgetExceeded { limit: 7 }
        ))
    ));
    Ok(())
}

#[test]
fn streaming_rejects_changed_identity_extra_bytes_and_unsupported_operations() -> TestResult {
    let input = b"4142";
    for (length, sha) in [
        (input.len(), l2_workbench::sha256(b"4143")),
        (2, l2_workbench::sha256(b"41")),
    ] {
        assert!(matches!(
            run_stream(
                &mut Cursor::new(input),
                &Operation::HexDecode {},
                length,
                &sha,
                limits()
            ),
            Err(StreamTransformError::InputChanged)
        ));
    }
    assert!(matches!(
        transform(input, &Operation::Reverse {}, limits()),
        Err(StreamTransformError::UnsupportedOperation)
    ));

    let samples = [
        (b"4142".to_vec(), Operation::HexDecode {}, 2),
        (b"QUJD".to_vec(), std_b64(), 4),
        (gzip(b"payload")?, Operation::GzipDecompress {}, 1),
        (zlib(b"payload")?, Operation::ZlibDecompress {}, 1),
        (
            b"data".to_vec(),
            Operation::Slice {
                start: 0,
                length: None,
            },
            1,
        ),
    ];
    for (bytes, op, extra) in samples {
        let sha = l2_workbench::sha256(&bytes);
        let result = run_stream(
            &mut Cursor::new(&bytes),
            &op,
            bytes.len() + extra,
            &sha,
            limits(),
        );
        assert!(
            matches!(result, Err(StreamTransformError::InputChanged)),
            "{op:?}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn source_read_errors_are_preserved_for_every_stream_operation() {
    for op in stream_ops() {
        for kind in [
            io::ErrorKind::InvalidData,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::Other,
        ] {
            let result = run_stream(&mut FailingReader(kind), &op, 4, "unused", limits());
            assert!(
                matches!(result, Err(StreamTransformError::Io(ref error)) if error.kind() == kind && error.to_string() == "injected source failure"),
                "{op:?}, {kind:?}: {result:?}"
            );
        }
    }
}

#[test]
fn stream_workspace_requires_shared_memory_admission_before_reading() -> TestResult {
    let memory = MemoryBudget::new(STREAM_WORKSPACE_BYTES);
    let lease = memory.try_reserve(MemoryClass::Executor, 1)?;
    // A tiny header requests the largest possible gzip extra field
    let header = b"\x1f\x8b\x08\x04\x00\x00\x00\x00\x00\x00\xff\xff";
    let header_sha = l2_workbench::sha256(header);
    let mut reader = Cursor::new(header);
    let denied = stream_transform(
        &mut reader,
        &mut Vec::new(),
        &Operation::GzipDecompress {},
        StreamInput {
            length: header.len(),
            sha256: &header_sha,
        },
        limits(),
        &memory,
    );
    assert!(matches!(
        denied,
        Err(StreamTransformError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(reader.position(), 0);
    drop(lease);

    let input = b"4142";
    let sha = l2_workbench::sha256(input);
    let mut out = Vec::new();
    stream_transform(
        &mut Cursor::new(input),
        &mut out,
        &Operation::HexDecode {},
        StreamInput {
            length: input.len(),
            sha256: &sha,
        },
        limits(),
        &memory,
    )?;
    assert_eq!(out, b"AB");
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn malformed_streams_verify_the_complete_source_before_reporting_rejection() {
    let malformed = [
        (b"z142".as_slice(), Operation::HexDecode {}),
        (b"!!!!", std_b64()),
        (&[0; 12], Operation::GzipDecompress {}),
        (&[0; 4], Operation::ZlibDecompress {}),
    ];
    for (bytes, op) in malformed {
        let wrong_sha = l2_workbench::sha256(&vec![b'x'; bytes.len()]);
        let changed = run_stream(
            &mut Cursor::new(bytes),
            &op,
            bytes.len(),
            &wrong_sha,
            limits(),
        );
        assert!(
            matches!(changed, Err(StreamTransformError::InputChanged)),
            "changed {op:?}: {changed:?}"
        );

        let actual_sha = l2_workbench::sha256(bytes);
        let short = run_stream(
            &mut Cursor::new(bytes),
            &op,
            bytes.len() + 4,
            &actual_sha,
            limits(),
        );
        assert!(
            matches!(short, Err(StreamTransformError::InputChanged)),
            "short {op:?}: {short:?}"
        );

        let io_err = run_stream(
            &mut PrefixThenError(Cursor::new(bytes)),
            &op,
            bytes.len() + 4,
            &actual_sha,
            limits(),
        );
        assert!(
            matches!(io_err, Err(StreamTransformError::Io(ref err)) if err.to_string() == "late source failure"),
            "I/O {op:?}: {io_err:?}"
        );
    }
}

#[test]
fn interrupted_source_reads_retry_without_losing_identity() -> TestResult {
    let inputs = [
        b"4142".to_vec(),
        b"QUI=".to_vec(),
        gzip(b"AB")?,
        zlib(b"AB")?,
        b"AB".to_vec(),
    ];
    for (bytes, op) in inputs.into_iter().zip(stream_ops()) {
        let sha = l2_workbench::sha256(&bytes);
        let mut reader = InterruptOnce {
            data: Cursor::new(&bytes),
            interrupted: false,
        };
        assert_eq!(
            run_stream(&mut reader, &op, bytes.len(), &sha, limits())?,
            b"AB",
            "{op:?}"
        );

        let permanent = run_stream(
            &mut FailingReader(io::ErrorKind::Interrupted),
            &op,
            4,
            "unused",
            limits(),
        );
        assert!(
            matches!(permanent, Err(StreamTransformError::Io(ref err)) if err.kind() == io::ErrorKind::Interrupted),
            "{op:?}: {permanent:?}"
        );
    }
    Ok(())
}
