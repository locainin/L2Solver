use super::{TestResult, flow_id, frames, ingest_frames, temp_store};
use l2_workbench::{
    job::{MemoryBudget, MemoryClass},
    reconstruction::Limits,
};

#[test]
fn indexed_flow_pages_and_cohorts_use_shared_case_budget() -> TestResult {
    // Single flow investigation
    let (_t1, mut s1) = temp_store()?;
    let src1 = ingest_frames(
        &mut s1,
        "flow.pcap",
        &[frames::tcp(false, 100, 2, b"hello")?],
    )?;
    let f1 = flow_id(&s1, &src1.source_id, 1)?;
    let expected = s1.investigate_flow(f1)?;
    let b1 = MemoryBudget::new(1_000_000);
    s1.set_memory_budget(b1.clone())?;
    assert!(s1.set_memory_budget(MemoryBudget::new(1)).is_err());
    let actual = s1.investigate_flow(f1)?;
    assert_eq!(actual.case, expected.case);
    assert!(b1.snapshot()?.used(MemoryClass::Case) > 0);
    drop(actual);
    assert_eq!(b1.snapshot()?.used_bytes, 0);

    // Supplementary flow pages
    let (_t2, mut s2) = temp_store()?;
    let src2 = ingest_frames(
        &mut s2,
        "flow.pcap",
        &[
            frames::tcp(false, 100, 2, b"first")?,
            frames::tcp(false, 105, 0x10, b"second")?,
            frames::tcp(false, 111, 0x10, b"third")?,
        ],
    )?;
    let f2 = flow_id(&s2, &src2.source_id, 1)?;
    let b2 = MemoryBudget::new(1_000_000);
    s2.set_memory_budget(b2.clone())?;
    let mut pages = 0;
    s2.visit_flow_pages_after_prefix(
        f2,
        1,
        Limits {
            frames: 1,
            ..Limits::default()
        },
        |page| {
            assert!(b2.snapshot()?.used(MemoryClass::Case) > 0);
            pages += 1;
            drop(page);
            Ok(())
        },
    )?;
    assert_eq!((pages, b2.snapshot()?.used_bytes), (2, 0));

    // IP-pair cohort analyses
    let (_t3, mut s3) = temp_store()?;
    ingest_frames(
        &mut s3,
        "cohort.pcap",
        &[
            frames::tcp_ports(false, (40_000, 8_000), 100, 2, b"first")?,
            frames::tcp_ports(false, (41_000, 8_000), 200, 2, b"second")?,
        ],
    )?;
    let b3 = MemoryBudget::new(1_000_000);
    s3.set_memory_budget(b3.clone())?;
    let mut cohorts = 0;
    s3.visit_ip_pair_cohort_analyses(Limits::default(), |cohort| {
        assert!(b3.snapshot()?.used(MemoryClass::Case) > 0);
        cohorts += 1;
        drop(cohort);
        Ok(())
    })?;
    assert_eq!((cohorts, b3.snapshot()?.used_bytes), (1, 0));
    Ok(())
}
