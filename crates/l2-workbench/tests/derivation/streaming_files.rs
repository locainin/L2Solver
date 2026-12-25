use super::support::{TestResult, base64_decode};
use base64::{engine::general_purpose::STANDARD, write::EncoderWriter};
use flate2::{Compression, write::GzEncoder};
use l2_workbench::{
    artifact::{
        ArtifactAnalysisOptions, ArtifactValidationState, analyze_artifacts,
        zip::{ZipReaderBudget, ZipReaderLimits, inspect_zip_from_reader_with_source_sha256},
    },
    derivation::{
        Base64Alphabet, Base64Padding, Operation, StreamInput, StreamLimits, stream_transform,
    },
    job::MemoryBudget,
};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

fn file_sha256(path: &Path) -> Result<String, Box<dyn Error>> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut block = [0; 16 * 1024];
    loop {
        let read = file.read(&mut block)?;
        if read == 0 {
            break;
        }
        hash.update(block.get(..read).ok_or("invalid hash buffer")?);
    }
    Ok(l2_core::hex::encode_hex(&hash.finalize()))
}

fn test_png() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&[3, 4, 5])?;
    writer.finish()?;
    Ok(bytes)
}

fn write_test_archive(path: &Path, png: &[u8]) -> TestResult {
    let mut zip = zip::ZipWriter::new(File::create(path)?);
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("large.bin", opts)?;
    for index in 0..17 * 64 {
        zip.write_all(&[u8::try_from(index % 251)?; 16 * 1024])?;
    }
    zip.start_file("image.png", opts)?;
    zip.write_all(png)?;
    zip.finish()?;
    Ok(())
}

#[test]
fn large_encoded_gzip_archive_streams_to_strict_zip_validation_and_member_analysis() -> TestResult {
    let dir = tempfile::tempdir()?;
    let [zip_path, encoded_path, gzip_path, decoded_zip_path] = [
        "independent.zip",
        "encoded.txt",
        "decoded.gz",
        "decoded.zip",
    ]
    .map(|name| dir.path().join(name));
    let png = test_png()?;
    write_test_archive(&zip_path, &png)?;
    let zip_len = usize::try_from(zip_path.metadata()?.len())?;
    assert!(zip_len > 16 * 1024 * 1024);
    let original_hash = file_sha256(&zip_path)?;

    let b64 = EncoderWriter::new(File::create(&encoded_path)?, &STANDARD);
    let mut gz = GzEncoder::new(b64, Compression::none());
    io::copy(&mut File::open(&zip_path)?, &mut gz)?;
    gz.finish()?.finish()?;
    let encoded_len = usize::try_from(encoded_path.metadata()?.len())?;
    let encoded_hash = file_sha256(&encoded_path)?;

    let lim = StreamLimits {
        max_input_bytes: 64 * 1024 * 1024,
        max_output_bytes: 64 * 1024 * 1024,
        max_work_bytes: 128 * 1024 * 1024,
        max_expansion_ratio: 1000,
    };
    let memory = MemoryBudget::new(2 * 1024 * 1024);
    let first = stream_transform(
        &mut File::open(&encoded_path)?,
        &mut File::create(&gzip_path)?,
        &base64_decode(Base64Alphabet::Standard, Base64Padding::Required),
        StreamInput {
            length: encoded_len,
            sha256: &encoded_hash,
        },
        lim,
        &memory,
    )?;
    let second = stream_transform(
        &mut File::open(&gzip_path)?,
        &mut File::create(&decoded_zip_path)?,
        &Operation::GzipDecompress {},
        StreamInput {
            length: first.output_length,
            sha256: &first.output_sha256,
        },
        lim,
        &memory,
    )?;
    assert_eq!(
        (second.output_length, second.output_sha256.as_str()),
        (zip_len, original_hash.as_str())
    );
    assert_eq!(file_sha256(&encoded_path)?, encoded_hash);

    let mut budget = ZipReaderBudget {
        read_bytes_remaining: 4 * 1024 * 1024,
        expanded_bytes_remaining: 1024 * 1024,
    };
    let archive = inspect_zip_from_reader_with_source_sha256(
        &mut File::open(&decoded_zip_path)?,
        second.output_length,
        &second.output_sha256,
        ZipReaderLimits::default(),
        0,
        &mut budget,
    )?;
    assert_eq!(archive.entry_count, 2);
    let member = archive
        .entries
        .iter()
        .find_map(|entry| entry.content.as_deref())
        .ok_or("validated member missing")?;
    assert_eq!(member, png);
    let analysis = analyze_artifacts(member, ArtifactAnalysisOptions::default())?;
    assert!(
        analysis.artifacts.iter().any(|a| {
            a.bytes == png && a.validation.state == ArtifactValidationState::Validated
        })
    );
    Ok(())
}
