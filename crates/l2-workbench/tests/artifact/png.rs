use std::error::Error;

use super::image_support::structural_png;
use l2_workbench::artifact::{self, FileRange, PNG_SIGNATURE, PngError, PngLimits};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn png_unknown_ranges_bytes_iend() -> TestResult {
    let payload = [0x21, 0x22, 0x23];
    let bytes = png_with_private_payload(&payload)?;
    let report = artifact::parse_png(&bytes, PngLimits::default())?;
    assert_eq!(report.chunks.len(), 3);
    let chunk = report.chunks.get(1).ok_or("missing private chunk")?;
    assert_eq!(chunk.payload, payload);
    assert_eq!(
        (chunk.payload_range.offset, chunk.payload_range.length),
        (PNG_SIGNATURE.len() + 25 + 8, payload.len())
    );
    assert!(chunk.is_private() && !chunk.is_critical() && chunk.is_safe_to_copy());
    assert_eq!(report.bytes_after_iend, b"tail");
    assert_eq!(
        report.bytes_after_iend_range,
        FileRange {
            offset: bytes.len() - 4,
            length: 4,
        }
    );
    Ok(())
}

#[test]
fn png_nested_signature_chunk_payload() -> TestResult {
    let nested = minimal_png()?;
    let bytes = png_with_private_payload(&nested)?;
    let report = artifact::parse_png(&bytes, PngLimits::default())?;
    let nested_chunks: Vec<_> = report.nested_png_chunks().collect();
    assert_eq!(nested_chunks.len(), 1);
    let chunk = nested_chunks.first().ok_or("missing nested PNG")?;
    assert_eq!(chunk.payload, nested.as_slice());
    assert_eq!(
        artifact::parse_png(chunk.payload, PngLimits::default())?
            .chunks
            .len(),
        2
    );
    Ok(())
}

#[test]
fn png_bad_invalid_chunk_type() -> TestResult {
    let mut bad_sig = minimal_png()?;
    *bad_sig.first_mut().ok_or("empty PNG")? ^= 0xff;
    let mut truncated = PNG_SIGNATURE.to_vec();
    truncated.extend_from_slice(&u32::MAX.to_be_bytes());
    truncated.extend_from_slice(b"abCd");
    let mut bad_crc = minimal_png()?;
    *bad_crc
        .get_mut(PNG_SIGNATURE.len() + 24)
        .ok_or("missing CRC")? ^= 0xff;

    assert!(matches!(
        artifact::parse_png(&bad_sig, PngLimits::default()),
        Err(PngError::InvalidSignature)
    ));
    assert!(matches!(
        artifact::parse_png(&truncated, PngLimits::default()),
        Err(PngError::TruncatedChunk)
    ));
    assert!(matches!(
        artifact::parse_png(&bad_crc, PngLimits::default()),
        Err(PngError::InvalidChecksum { .. })
    ));
    for chunk_type in [*b"ab1d", *b"abcd"] {
        let bytes = structural_png(&[(chunk_type, &[])])?;
        assert!(matches!(
            artifact::parse_png(&bytes, PngLimits::default()),
            Err(PngError::InvalidChunkType { .. })
        ));
    }
    Ok(())
}

#[test]
fn png_requires_zero_length_iend() -> TestResult {
    let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
    let cases = [
        (
            raw_png(&[(*b"abCd", &[]), (*b"IEND", &[])])?,
            PngError::IhdrNotFirst,
        ),
        (raw_png(&[(*b"IHDR", &ihdr)])?, PngError::MissingIend),
        (
            raw_png(&[(*b"IHDR", &ihdr), (*b"IEND", &[0x00])])?,
            PngError::InvalidIendLength,
        ),
        (
            raw_png(&[(*b"IHDR", &[0x01]), (*b"IEND", &[])])?,
            PngError::InvalidIhdrLength,
        ),
    ];
    for (bytes, expected) in cases {
        assert_eq!(
            artifact::parse_png(&bytes, PngLimits::default()).err(),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn png_enforces_input_chunk_budgets() -> TestResult {
    let bytes = minimal_png()?;
    assert!(matches!(
        artifact::parse_png(
            &bytes,
            PngLimits {
                max_input_bytes: bytes.len() - 1,
                ..PngLimits::default()
            }
        ),
        Err(PngError::InputTooLarge { .. })
    ));
    assert!(matches!(
        artifact::parse_png(
            &bytes,
            PngLimits {
                max_chunks: 1,
                ..PngLimits::default()
            }
        ),
        Err(PngError::TooManyChunks { .. })
    ));
    Ok(())
}

fn png_with_private_payload(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = structural_png(&[(*b"abCd", payload)])?;
    bytes.extend_from_slice(b"tail");
    Ok(bytes)
}

pub(super) fn minimal_png() -> Result<Vec<u8>, Box<dyn Error>> {
    structural_png(&[])
}

fn raw_png(chunks: &[([u8; 4], &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = PNG_SIGNATURE.to_vec();
    for (chunk_type, payload) in chunks {
        let mut crc = crc32fast::Hasher::new();
        crc.update(chunk_type);
        crc.update(payload);
        bytes.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
        bytes.extend_from_slice(chunk_type);
        bytes.extend_from_slice(payload);
        bytes.extend_from_slice(&crc.finalize().to_be_bytes());
    }
    Ok(bytes)
}
