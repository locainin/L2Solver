use super::verification_budget;
use std::io;

#[test]
fn large_stream_admission_uses_observed_size_and_checked_probes() -> io::Result<()> {
    let mib = 1024 * 1024;
    let large = verification_budget(513 * mib, 65 * 1024 * mib, 8)?;
    assert_eq!(large.logical_probe, 65 * 1024 * mib + 1);
    assert!(large.canonical >= large.logical_probe);
    assert!(verification_budget(20, 65 * 1024 * mib, 8).is_err());
    assert!(verification_budget(u64::MAX, u64::MAX, 8).is_err());
    assert!(verification_budget(513 * mib, 65 * 1024 * mib, 2).is_err());
    assert_eq!(verification_budget(20, 0, 8)?.logical_probe, 1);
    Ok(())
}
