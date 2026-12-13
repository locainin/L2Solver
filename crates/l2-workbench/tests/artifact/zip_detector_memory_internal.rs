use super::{TestResult, zip_support};
use crate::{
    artifact::zip::has_zip_end_record_with_memory,
    job::{MemoryBudget, MemoryClass, MemoryError},
};

#[test]
fn zip64_detector_memory_admission_recognition_and_miss() -> TestResult {
    let mut source = vec![0; 70_000];
    source.extend_from_slice(&zip_support::zip64_count_archive(0));

    let tight = MemoryBudget::new(70_000);
    let lease = tight.try_reserve(MemoryClass::Executor, 13)?;
    assert!(matches!(
        has_zip_end_record_with_memory(&source, &lease),
        Err(MemoryError::Limit { .. })
    ));
    assert_eq!((lease.bytes(), tight.snapshot()?.used_bytes), (13, 13));

    let ample = MemoryBudget::new(200_000);
    let lease = ample.try_reserve(MemoryClass::Executor, 13)?;
    assert!(has_zip_end_record_with_memory(&source, &lease)?);
    assert_eq!((lease.bytes(), ample.snapshot()?.used_bytes), (13, 13));

    let small = MemoryBudget::new(1_024);
    let lease = small.try_reserve(MemoryClass::Executor, 0)?;
    assert!(!has_zip_end_record_with_memory(b"ordinary bytes", &lease)?);
    assert_eq!(lease.bytes(), 0);
    Ok(())
}
