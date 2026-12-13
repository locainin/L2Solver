use super::{TestResult, png_with_chunks};
use crate::{
    artifact::{
        PngChunk, PngError, PngLimits, PngRangeChunk, PngReadError, png::parse_png_optional_memory,
    },
    job::{MemoryBudget, MemoryClass, MemoryError},
};
use std::mem::size_of;

#[test]
fn png_slice_memory_admission_retention_and_rollback() -> TestResult {
    let png = png_with_chunks(0)?;
    let range_cap = 4 * size_of::<PngRangeChunk>();
    let borrowed_cap = 2 * size_of::<PngChunk<'_>>();
    let tight = MemoryBudget::new(7 + u64::try_from(range_cap + borrowed_cap - 1)?);
    let mut lease = tight.try_reserve(MemoryClass::Executor, 7)?;
    assert!(matches!(
        parse_png_optional_memory(&png, PngLimits::default(), Some(&mut lease)),
        Err(PngReadError::Memory(MemoryError::Limit { .. }))
    ));
    assert!(tight.snapshot()?.peak_bytes >= 7 + u64::try_from(range_cap)?);
    assert_eq!((lease.bytes(), tight.snapshot()?.used_bytes), (7, 7));

    let budget = MemoryBudget::new(16 * 1024);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 11)?;
    let extended = png_with_chunks(2)?;
    let report = parse_png_optional_memory(&extended, PngLimits::default(), Some(&mut lease))?;
    let report_bytes = report.chunks.capacity() * size_of::<PngChunk<'_>>();
    assert_eq!(report.chunks.len(), 4);
    assert_eq!(
        (lease.bytes(), budget.snapshot()?.used_bytes),
        (11 + u64::try_from(report_bytes)?, lease.bytes())
    );
    drop((report, lease));
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let mut corrupt = png;
    *corrupt.last_mut().ok_or("missing IEND CRC")? ^= 1;
    let mut lease = budget.try_reserve(MemoryClass::Executor, 11)?;
    assert!(matches!(
        parse_png_optional_memory(&corrupt, PngLimits::default(), Some(&mut lease)),
        Err(PngReadError::Format(PngError::InvalidChecksum { .. }))
    ));
    assert!(budget.snapshot()?.peak_bytes > 11);
    assert_eq!((lease.bytes(), budget.snapshot()?.used_bytes), (11, 11));
    Ok(())
}
