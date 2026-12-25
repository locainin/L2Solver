use crate::support::TestResult;
use l2_workbench::{
    job::cache::{SourceFingerprint, SourceIdentity},
    sha256,
};
use std::{
    cell::Cell,
    fs,
    io::{self, Seek, SeekFrom, Write},
    path::PathBuf,
};

fn temp_source(bytes: &[u8]) -> TestResult<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source.bin");
    fs::write(&source, bytes)?;
    Ok((dir, source))
}

#[test]
fn expected_length_blocks_fingerprinting_and_hashing_before_any_content_read() -> TestResult {
    let (_dir, source) = temp_source(&vec![3_u8; 256 * 1024])?;
    let mut file = fs::File::open(source)?;
    assert!(
        SourceFingerprint::fast_open_file_with_expected_length_and_observer(&mut file, 1, |_| Ok(
            ()
        ))
        .is_err()
    );
    assert_eq!(file.stream_position()?, 0);
    let mut checks = 0;
    assert!(
        SourceIdentity::sha256_open_file_with_expected_length_and_check(
            &mut file,
            1,
            || {
                checks += 1;
                Ok(())
            },
            |_| Ok(())
        )
        .is_err()
    );
    assert_eq!((checks, file.stream_position()?), (0, 0));
    Ok(())
}

#[test]
fn fingerprint_read_reservation_matches_whole_and_three_range_samples() {
    for (length, expected) in [
        (0, 0),
        (65_537, 65_537),
        (196_608, 196_608),
        (196_609, 196_608),
        (1_000_000, 196_608),
    ] {
        assert_eq!(
            SourceFingerprint::sample_read_bytes(length),
            expected,
            "source length {length}"
        );
    }
}

#[test]
fn fingerprint_and_hash_observers_report_completed_reads_and_cancellation() -> TestResult {
    let (_dir, source) = temp_source(&vec![0_u8; 256 * 1024])?;
    let mut file = fs::File::open(&source)?;
    let mut observed = 0_usize;
    SourceFingerprint::fast_open_file_with_expected_length_and_observer(
        &mut file,
        256 * 1024,
        |count| {
            observed += count;
            Ok(())
        },
    )?;
    assert_eq!(observed, 3 * 64 * 1024);

    // Path fingerprint observer matches fast() and reports each sample read
    let mut path_observed = 0_usize;
    let actual = SourceFingerprint::fast_with_observer(&source, |count| {
        path_observed += count;
        Ok(())
    })?;
    assert_eq!(actual, SourceFingerprint::fast(&source)?);
    assert_eq!(path_observed, 3 * 64 * 1024);

    // Cancelled open-file hash reports only successful reads
    let (mut checks, mut observed) = (0, 0_usize);
    assert!(
        SourceIdentity::sha256_open_file_with_expected_length_and_check(
            &mut file,
            256 * 1024,
            || {
                checks += 1;
                if checks == 2 {
                    Err(io::Error::other("cancelled"))
                } else {
                    Ok(())
                }
            },
            |count| {
                observed += count;
                Ok(())
            },
        )
        .is_err()
    );
    assert_eq!(observed, 64 * 1024);

    // Path hash checks cancellation and reports completed reads
    let cancelled = Cell::new(false);
    let mut path_hash_observed = 0_usize;
    assert!(
        SourceIdentity::sha256_file_with_check_and_observer(
            &source,
            || {
                if cancelled.get() {
                    Err(io::Error::other("cancelled during source hashing"))
                } else {
                    Ok(())
                }
            },
            |count| {
                path_hash_observed += count;
                cancelled.set(true);
                Ok(())
            },
        )
        .is_err()
    );
    assert_eq!(path_hash_observed, 64 * 1024);
    Ok(())
}

#[test]
fn opened_file_and_path_identity_match_source_bytes_and_stop_on_cancel_or_growth() -> TestResult {
    let bytes = vec![42_u8; 256 * 1024 + 7];
    let (_dir, source) = temp_source(&bytes)?;
    let mut file = fs::File::open(&source)?;
    file.seek(SeekFrom::Start(99))?;
    assert_eq!(
        SourceFingerprint::fast_open_file(&mut file)?,
        SourceFingerprint::fast(&source)?
    );
    file.seek(SeekFrom::Start(99))?;
    let expected = SourceIdentity::from_sha256(sha256(&bytes))?;
    assert_eq!(SourceIdentity::sha256_open_file(&mut file)?, expected);

    let mut observed = 0_usize;
    let actual = SourceIdentity::sha256_file_with_check_and_observer(
        &source,
        || Ok(()),
        |count| {
            observed += count;
            Ok(())
        },
    )?;
    assert_eq!((actual, observed), (expected, bytes.len()));

    // Open-file digest stops on cancellation check failure
    let mut checks = 0;
    let error = SourceIdentity::sha256_open_file_with_check(&mut file, || {
        checks += 1;
        if checks == 3 {
            Err(io::Error::other("cancelled during hashing"))
        } else {
            Ok(())
        }
    })
    .err()
    .ok_or("cancelled hashing completed")?;
    assert!(error.to_string().contains("cancelled during hashing"));
    assert_eq!(checks, 3);

    // Open-file digest rejects growth after the opening length
    let (_gdir, growing) = temp_source(&vec![0_u8; 128 * 1024])?;
    let mut gfile = fs::File::open(&growing)?;
    let mut writer = fs::OpenOptions::new().append(true).open(&growing)?;
    let growth = vec![1_u8; 64 * 1024];
    let mut growth_checks = 0;
    let result = SourceIdentity::sha256_open_file_with_check(&mut gfile, || {
        growth_checks += 1;
        if growth_checks >= 2 {
            writer.write_all(&growth)?;
        }
        Ok(())
    });
    assert!(result.is_err(), "growing source was accepted");
    assert!(
        growth_checks <= 4,
        "hashing did not stop at the opening length"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn source_identities_reject_non_regular_unreadable_and_symlink_handles() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut directory = fs::File::open(dir.path())?;
    assert!(SourceFingerprint::fast_open_file(&mut directory).is_err());
    assert!(SourceIdentity::sha256_open_file(&mut directory).is_err());

    let write_path = dir.path().join("write-only.bin");
    let mut write_only = fs::File::create(&write_path)?;
    write_only.write_all(b"x")?;
    assert!(SourceFingerprint::fast_open_file(&mut write_only).is_err());
    assert!(SourceIdentity::sha256_open_file(&mut write_only).is_err());

    let link = dir.path().join("linked.bin");
    std::os::unix::fs::symlink(&write_path, &link)?;
    assert!(SourceFingerprint::fast_with_observer(&link, |_| Ok(())).is_err());
    assert!(
        SourceIdentity::sha256_file_with_check_and_observer(&link, || Ok(()), |_| Ok(())).is_err()
    );
    Ok(())
}

#[test]
fn whole_and_three_range_fingerprints_keep_exact_digest_format() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source.bin");
    for size in [0_usize, 65_535, 65_536, 65_537, 131_073, 196_607, 196_608] {
        let bytes = (0..size)
            .map(|index| u8::try_from(index % 251))
            .collect::<Result<Vec<_>, _>>()?;
        fs::write(&source, &bytes)?;
        let fingerprint = SourceFingerprint::fast(&source)?;

        let mut expected_input = 0_u64.to_be_bytes().to_vec();
        expected_input.extend_from_slice(&u64::try_from(size)?.to_be_bytes());
        expected_input.extend_from_slice(&bytes);
        assert_eq!(fingerprint.size_bytes, u64::try_from(size)?);
        assert_eq!(
            fingerprint.sample_sha256,
            sha256(&expected_input),
            "whole-file sample identity changed for {size} bytes"
        );
    }

    for (size, ranges) in [
        (
            196_609_usize,
            [(0, 65_536), (65_536, 131_072), (131_073, 196_609)],
        ),
        (
            262_144,
            [(0, 65_536), (98_304, 163_840), (196_608, 262_144)],
        ),
    ] {
        let bytes = (0..size)
            .map(|index| u8::try_from((index / 97 + index % 251) % 256))
            .collect::<Result<Vec<_>, _>>()?;
        fs::write(&source, &bytes)?;
        let fingerprint = SourceFingerprint::fast(&source)?;

        let mut expected_input = Vec::new();
        for (start, end) in ranges {
            expected_input.extend_from_slice(&u64::try_from(start)?.to_be_bytes());
            expected_input.extend_from_slice(&65_536_u64.to_be_bytes());
            expected_input
                .extend_from_slice(bytes.get(start..end).ok_or("invalid sample fixture")?);
        }
        assert_eq!(
            (fingerprint.size_bytes, fingerprint.sample_sha256),
            (u64::try_from(size)?, sha256(&expected_input)),
            "three-range sample identity changed for {size} bytes"
        );
    }
    Ok(())
}
