use super::{
    image_support::structural_png,
    zip_support::{FixtureEntry, build_zip},
};
use l2_workbench::{
    artifact::{
        AnalyzerError, ArtifactAnalysisOptions, ArtifactOrigin, analyze_artifacts,
        analyze_artifacts_with_memory,
    },
    job::{MemoryBudget, MemoryClass, MemoryError},
    sha256,
};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

type NestedArchive = (Vec<u8>, Vec<u8>, Vec<u8>);

fn nested_archive() -> Result<NestedArchive, Box<dyn Error>> {
    let png = structural_png(&[])?;
    let inner = build_zip(&[FixtureEntry::stored(b"image.png", &png)])?;
    let outer = build_zip(&[FixtureEntry::stored(b"inner.zip", &inner)])?;
    Ok((outer, inner, png))
}

#[test]
fn analyzer_source_admission_digest_and_pressure_rollback() -> TestResult {
    let memory = MemoryBudget::new(1024);
    let mut retained = memory.try_reserve(MemoryClass::Executor, 100)?;
    let blocker = memory.try_reserve(MemoryClass::Cache, 924)?;
    let source = b"source whose retained copy must be admitted";
    assert!(matches!(
        analyze_artifacts_with_memory(
            source,
            Some(&sha256(source)),
            ArtifactAnalysisOptions::default(),
            &mut retained,
        ),
        Err(AnalyzerError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(
        (retained.bytes(), memory.snapshot()?.used_bytes),
        (100, 1024)
    );
    drop((blocker, retained));
    assert_eq!(memory.snapshot()?.used_bytes, 0);

    let owned = b"source with no supplied identity".to_vec();
    let original = owned.clone();
    let budget = MemoryBudget::new(1024 * 1024);
    let mut retained = budget.try_reserve(MemoryClass::Executor, 0)?;
    let report = analyze_artifacts_with_memory(
        &owned,
        None,
        ArtifactAnalysisOptions::default(),
        &mut retained,
    )?;
    assert_eq!(
        (
            report.source_sha256.as_str(),
            owned.as_slice(),
            report.artifacts.first().map(|item| item.bytes.as_slice()),
        ),
        (
            sha256(&original).as_str(),
            original.as_slice(),
            Some(original.as_slice())
        )
    );
    assert!(retained.bytes() >= u64::try_from(original.len())?);
    drop((report, retained));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn nested_zip_working_set_retention_and_peak_minus_one_rollback() -> TestResult {
    let (outer, inner, png) = nested_archive()?;
    let options = ArtifactAnalysisOptions::default();
    let digest = sha256(&outer);

    let root = MemoryBudget::new(16 * 1024 * 1024);
    let work = root.try_working_set(8 * 1024 * 1024)?;
    let before = root.snapshot()?;
    let outside = root.try_reserve(
        MemoryClass::Cache,
        before.limit_bytes - before.used_bytes - before.working_sets.reserved_bytes,
    )?;
    let mut retained = work.budget().try_reserve(MemoryClass::Executor, 0)?;
    let report = analyze_artifacts_with_memory(&outer, Some(&digest), options, &mut retained)?;
    assert!(report.artifacts.iter().any(|a| a.bytes == outer));
    assert!(report.artifacts.iter().any(|a| a.bytes == inner));
    assert!(report.artifacts.iter().any(|a| {
        a.bytes == png
            && a.origins
                .iter()
                .any(|o| matches!(o, ArtifactOrigin::ArchiveMember { .. }))
    }));
    let live_payload: usize = report.artifacts.iter().map(|a| a.bytes.capacity()).sum();
    assert!(retained.bytes() >= u64::try_from(live_payload)?);
    assert_eq!(report, analyze_artifacts(&outer, options)?);
    drop((report, retained, outside, work));
    assert_eq!(root.snapshot()?.used_bytes, 0);

    let ample = MemoryBudget::new(16 * 1024 * 1024);
    let mut lease = ample.try_reserve(MemoryClass::Executor, 0)?;
    let report = analyze_artifacts_with_memory(&outer, Some(&digest), options, &mut lease)?;
    let peak = ample.snapshot()?.peak_bytes;
    assert!(peak > 0);
    drop((report, lease));
    assert_eq!(ample.snapshot()?.used_bytes, 0);

    let constrained = MemoryBudget::new(peak - 1);
    let mut lease = constrained.try_reserve(MemoryClass::Executor, 0)?;
    assert!(matches!(
        analyze_artifacts_with_memory(&outer, Some(&digest), options, &mut lease),
        Err(AnalyzerError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!((lease.bytes(), constrained.snapshot()?.used_bytes), (0, 0));
    Ok(())
}

#[test]
fn gzip_transform_admits_small_actual_output_without_reserving_its_policy_ceiling() -> TestResult {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let content = vec![0x91; 32 * 1024];
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&content)?;
    let compressed = gzip.finish()?;
    let memory_limit = 1536 * 1024;
    let memory = MemoryBudget::new(memory_limit);
    let mut lease = memory.try_reserve(MemoryClass::Executor, 0)?;
    let options = ArtifactAnalysisOptions::default();
    assert!(
        u64::try_from(options.limits.max_transform_output_bytes)?
            + l2_workbench::derivation::STREAM_WORKSPACE_BYTES
            > memory_limit
    );
    let report = analyze_artifacts_with_memory(
        &compressed,
        Some(&sha256(&compressed)),
        options,
        &mut lease,
    )?;
    assert!(report.artifacts.iter().any(|a| a.bytes == content));
    let capacity: usize = report.artifacts.iter().map(|a| a.bytes.capacity()).sum();
    assert!(lease.bytes() >= u64::try_from(capacity)?);
    drop((report, lease));
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}
