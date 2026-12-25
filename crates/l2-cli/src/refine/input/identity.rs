//! Fast sample fingerprinting and strong SHA-256 identity computation for refine inputs

use super::super::{analysis_memory, hash, invalid_input, output::SourceIdentityWriter};
use super::snapshot::{
    CancellableReader, MetadataFingerprint, check_meta, checked_length, checked_total,
    copy_precharged_str, metadata_fingerprint, open_identity_source, read_len_with_eof,
    read_snapshot_inner, record_source_read,
};
use super::{InputSet, InputSpec, LoadedSource, LoadedSources, RangeSource, SourceData};
use l2_workbench::job::{
    Job, MemoryBudget, MemoryClass, MemoryLease,
    cache::{SourceFingerprint, SourceIdentity},
};
use serde::Serialize;
use std::{error::Error, fs::File, io};

/// A bounded local hint; only the ordered full digest proves source content identity
pub(in crate::refine) struct FingerprintedSources {
    pub(in crate::refine) identity: SourceIdentity,
    pub(in crate::refine) labels: Vec<String>,
    pub(in crate::refine) total_bytes: u64,
    pub(in crate::refine) sample_set_sha256: String,
    _memory: MemoryLease,
}

#[derive(Serialize)]
struct SampledSource<'a> {
    label: &'a str,
    expected_length: Option<usize>,
    expected_sha256: Option<&'a str>,
    fingerprint: Option<SourceFingerprint>,
    skipped_metadata: Option<MetadataFingerprint>,
}

pub(in crate::refine) fn fingerprint_sources(
    input_set: &InputSet,
    total_limit: usize,
    per_file_limit: usize,
    job: &Job,
) -> Result<FingerprintedSources, Box<dyn Error>> {
    let count = input_set.sources.len();
    let (mut scratch, mut retained) = fingerprint_memory(input_set)?;
    let mut sampled = Vec::new();
    let mut labels = Vec::new();
    sampled.try_reserve_exact(count)?;
    labels.try_reserve_exact(count)?;
    analysis_memory::charge(
        &mut scratch,
        (sampled.capacity() - count)
            .checked_mul(std::mem::size_of::<SampledSource<'_>>())
            .ok_or("fingerprint scratch size overflows")?,
    )?;
    analysis_memory::charge(
        &mut retained,
        (labels.capacity() - count)
            .checked_mul(std::mem::size_of::<String>())
            .ok_or("fingerprint metadata size overflows")?,
    )?;
    let mut total = 0_u64;
    let mut memory_bytes = 0_usize;
    for (spec, plan) in input_set.sources.iter().zip(&input_set.plans) {
        job.check_cancelled()?;
        let mut file = open_identity_source(input_set, spec)?;
        let metadata = metadata_fingerprint(&file.metadata()?);
        if metadata != plan.metadata {
            return Err(invalid_input("input artifact changed during refinement"));
        }
        let length = plan.length;
        if plan.omission.is_none() && length <= per_file_limit {
            memory_bytes = checked_total(memory_bytes, length, total_limit)?;
        }
        total = total
            .checked_add(u64::try_from(length)?)
            .ok_or_else(|| invalid_input("input source byte total overflows"))?;
        let fingerprint = if plan.omission.is_none() {
            Some(sample_fingerprint(
                input_set,
                &mut file,
                length,
                job,
                &mut scratch,
            )?)
        } else {
            None
        };
        sampled.push(SampledSource {
            label: &spec.label,
            expected_length: spec.expected_length,
            expected_sha256: spec.expected_sha256.as_deref(),
            fingerprint,
            skipped_metadata: plan.omission.map(|_| metadata),
        });
        labels.push(copy_precharged_str(&spec.label, &mut retained)?);
    }

    let (identity, sample_set_sha256) = sample_set_identity(&sampled, total)?;
    let digest_bytes = sample_set_sha256
        .capacity()
        .checked_add(match &identity {
            SourceIdentity::Fast(fingerprint) => fingerprint.sample_sha256.capacity(),
            _ => 0,
        })
        .ok_or("fingerprint digest size overflows")?;
    analysis_memory::charge(&mut retained, digest_bytes.saturating_sub(256))?;
    drop(sampled);
    drop(scratch);
    Ok(FingerprintedSources {
        identity,
        labels,
        total_bytes: total,
        sample_set_sha256,
        _memory: retained,
    })
}

fn fingerprint_memory(input: &InputSet) -> Result<(MemoryLease, MemoryLease), Box<dyn Error>> {
    let count = input.sources.len();
    let labels_bytes = input
        .sources
        .iter()
        .try_fold(0_usize, |total, spec| total.checked_add(spec.label.len()))
        .ok_or("fingerprint label size overflows")?;
    let scratch_bytes = count
        .checked_mul(std::mem::size_of::<SampledSource<'_>>() + 128)
        .and_then(|bytes| bytes.checked_add(64 * 1024 + 512))
        .ok_or("fingerprint scratch size overflows")?;
    let retained_bytes = count
        .checked_mul(std::mem::size_of::<String>())
        .and_then(|bytes| bytes.checked_add(labels_bytes))
        .and_then(|bytes| bytes.checked_add(256))
        .ok_or("fingerprint metadata size overflows")?;
    let scratch = input
        .memory
        .try_reserve(MemoryClass::Base, u64::try_from(scratch_bytes)?)?;
    let retained = input
        .memory
        .try_reserve(MemoryClass::Base, u64::try_from(retained_bytes)?)?;
    Ok((scratch, retained))
}

fn sample_fingerprint(
    input: &InputSet,
    file: &mut File,
    length: usize,
    job: &Job,
    scratch: &mut MemoryLease,
) -> Result<SourceFingerprint, Box<dyn Error>> {
    input
        .budget
        .reserve(SourceFingerprint::sample_read_bytes(u64::try_from(length)?))?;
    let fingerprint = SourceFingerprint::fast_open_file_with_expected_length_and_observer(
        file,
        u64::try_from(length)?,
        |count| record_source_read(job, count),
    )?;
    if fingerprint.size_bytes != u64::try_from(length)? {
        return Err(invalid_input(
            "input artifact changed while it was fingerprinted",
        ));
    }
    analysis_memory::charge(
        scratch,
        fingerprint.sample_sha256.capacity().saturating_sub(128),
    )?;
    Ok(fingerprint)
}

fn sample_set_identity(
    sampled: &[SampledSource<'_>],
    total: u64,
) -> Result<(SourceIdentity, String), Box<dyn Error>> {
    // The set hint binds ordering, labels, declarations, metadata, and bounded samples
    let digest = hash::hash_json(&("l2solver-refine-sample-set-v1", sampled))?;
    let identity = if sampled.iter().all(|entry| entry.fingerprint.is_some()) {
        let mut fingerprint = sampled
            .first()
            .and_then(|entry| entry.fingerprint.as_ref())
            .ok_or_else(|| invalid_input("input has no sources"))?
            .sample_hint();
        fingerprint.size_bytes = total;
        fingerprint.sample_sha256.clone_from(&digest);
        SourceIdentity::Fast(fingerprint)
    } else {
        SourceIdentity::Unavailable
    };
    Ok((identity, digest))
}

pub(in crate::refine) fn strong_source_identity(
    input_set: &InputSet,
    total_limit: usize,
    per_file_limit: usize,
    job: &Job,
) -> Result<SourceIdentity, Box<dyn Error>> {
    // One reusable read buffer and digest workspace cover each strong identity pass
    let _scratch = input_set
        .memory
        .try_reserve(MemoryClass::Base, 64 * 1024 + 512)?;
    let mut writer = SourceIdentityWriter::new()?;
    let mut total = 0_usize;
    for (spec, plan) in input_set.sources.iter().zip(&input_set.plans) {
        job.check_cancelled()?;
        if plan.omission.is_some() {
            return Err(invalid_input(
                "source read limit prevents full identity verification",
            ));
        }
        let mut file = open_identity_source(input_set, spec)?;
        check_meta(
            &file,
            &plan.metadata,
            "input artifact changed during refinement",
        )?;
        let length = plan.length;
        if length <= per_file_limit {
            total = checked_total(total, length, total_limit)?;
        }
        input_set
            .budget
            .reserve(read_len_with_eof(length, "source read length overflows")?)?;
        let SourceIdentity::Sha256(digest) =
            SourceIdentity::sha256_open_file_with_expected_length_and_check(
                &mut file,
                u64::try_from(length)?,
                || job.check_cancelled().map_err(io::Error::other),
                |count| record_source_read(job, count),
            )?
        else {
            return Err(invalid_input("source digest is unavailable"));
        };
        if spec
            .expected_sha256
            .as_ref()
            .is_some_and(|expected| expected != &digest)
        {
            return Err(invalid_input("artifact hash does not match its manifest"));
        }
        if checked_source_length(&file, spec, usize::MAX)? != length {
            return Err(invalid_input("input artifact changed while it was hashed"));
        }
        writer.push(u64::try_from(length)?, &digest)?;
    }
    let digest = writer.finish()?;
    Ok(SourceIdentity::from_sha256(digest)?)
}

fn checked_source_length(
    file: &File,
    spec: &InputSpec,
    maximum: usize,
) -> Result<usize, Box<dyn Error>> {
    checked_length(&file.metadata()?, spec.expected_length, maximum)
}

pub(in crate::refine) fn read_sources(
    input_set: &InputSet,
    total_limit: usize,
    per_file_limit: usize,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<LoadedSources, Box<dyn Error>> {
    let count = input_set.sources.len();
    let labels = input_set
        .sources
        .iter()
        .try_fold(0_usize, |total, source| {
            total.checked_add(source.label.len())
        })
        .ok_or("source label size overflows")?;
    let requested = count
        .checked_mul(std::mem::size_of::<LoadedSource>())
        .and_then(|bytes| bytes.checked_add(labels))
        .ok_or("loaded source metadata overflows")?;
    let mut metadata_memory = memory.try_reserve(MemoryClass::Base, u64::try_from(requested)?)?;
    let mut sources = Vec::new();
    sources
        .try_reserve_exact(count)
        .map_err(|_| io::Error::other("input source allocation failed"))?;
    analysis_memory::charge(
        &mut metadata_memory,
        (sources.capacity() - count)
            .checked_mul(std::mem::size_of::<LoadedSource>())
            .ok_or("loaded source metadata overflows")?,
    )?;
    let mut total_bytes = 0_usize;
    for (spec, plan) in input_set.sources.iter().zip(&input_set.plans) {
        job.check_cancelled()?;
        let label = copy_precharged_str(&spec.label, &mut metadata_memory)?;
        if let Some(omission) = plan.omission {
            sources.push(LoadedSource {
                label,
                data: SourceData::Skipped(omission),
            });
            continue;
        }
        let file = open_identity_source(input_set, spec)?;
        check_meta(
            &file,
            &plan.metadata,
            "input artifact changed during admission",
        )?;
        let length = plan.length;
        if length > per_file_limit {
            // Keep the verified identity, then hash content as the analyzer reads it
            sources.push(LoadedSource {
                label,
                data: SourceData::File(RangeSource {
                    length,
                    metadata: plan.metadata.clone(),
                }),
            });
        } else {
            let next_total = checked_total(total_bytes, length, total_limit)?;
            let data =
                read_memory_source(input_set, spec, file, length, per_file_limit, job, memory)?;
            total_bytes = next_total;
            sources.push(LoadedSource { label, data });
        }
    }
    Ok(LoadedSources {
        values: sources,
        _metadata_memory: metadata_memory,
    })
}

pub(super) fn read_memory_source(
    input: &InputSet,
    spec: &InputSpec,
    file: File,
    length: usize,
    per_file_limit: usize,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<SourceData, Box<dyn Error>> {
    let mut lease = memory.try_reserve(MemoryClass::Base, 0)?;
    let read_bytes = read_len_with_eof(length, "source read length overflows")?;
    let (bytes, sha256) = read_snapshot_inner(
        CancellableReader::new(file, job),
        per_file_limit,
        Some(length),
        spec.expected_sha256.as_deref(),
        Some(&mut lease),
        || input.budget.reserve(read_bytes),
    )?;
    let retained = bytes
        .capacity()
        .checked_add(sha256.capacity())
        .ok_or("source memory overflows")?;
    lease.try_resize(u64::try_from(retained)?)?;
    Ok(SourceData::Memory {
        bytes,
        sha256,
        _memory: Some(lease),
    })
}

#[cfg(test)]
pub(in crate::refine) fn read_sources_with_test_budget(
    input_set: &InputSet,
    total_limit: usize,
    per_file_limit: usize,
    job: &Job,
) -> Result<LoadedSources, Box<dyn Error>> {
    read_sources(
        input_set,
        total_limit,
        per_file_limit,
        job,
        &MemoryBudget::new(u64::MAX),
    )
}
