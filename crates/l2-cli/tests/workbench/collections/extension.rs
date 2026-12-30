//! Extending a frozen plan preserves its verified source package

use super::{TestResult, capture, fs, invoke, stored_zip};
use l2_workbench::sha256;

#[test]
fn extend_reuses_verified_packages_and_preserves_old_case() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let leaf = capture(&stored_zip(&[("note", b"leaf")])?, false)?;
    let inner = capture(&stored_zip(&[("child", &leaf)])?, false)?;
    let original = capture(&stored_zip(&[("child", &inner)])?, false)?;
    fs::write(root.join("source"), &original)?;
    let run = |args: &[&str], expected| invoke(root, args, expected).map(drop);
    run(
        &["investigate", "source", "-o", "old", "--max-depth", "0"],
        3,
    )?;
    let index = fs::read(root.join("old/investigation.json"))?;
    run(&["extend", "old.job", "-o", "new", "--max-depth", "0"], 1)?;
    run(
        &["extend", "old.job", "-o", "old/nested", "--max-depth", "1"],
        1,
    )?;
    assert!(!root.join("old/nested.job").exists());
    run(&["extend", "old.job", "-o", "new", "--max-depth", "1"], 3)?;
    assert!(!root.join("new.job/jobs/root").exists());
    assert!(root.join("new.job/reuse.json").is_file());
    assert_eq!(fs::read(root.join("old/investigation.json"))?, index);
    run(&["extend", "new.job", "-o", "final", "--max-depth", "2"], 0)?;
    assert!(!root.join("final.job/jobs").join(sha256(&inner)).exists());
    assert!(root.join("final").join(sha256(&leaf)).is_dir());
    run(&["verify", "final", "--source", "source"], 0)?;
    fs::remove_dir_all(root.join("new.job"))?;
    run(&["resume", "final.job"], 0)?;
    fs::write(root.join("old.job/steps/0000.json"), b"{}")?;
    run(
        &["extend", "old.job", "-o", "rejected", "--max-depth", "1"],
        1,
    )?;
    assert!(!root.join("rejected.job").exists());
    fs::write(root.join("final.job/reuse.json"), b"{}")?;
    run(&["resume", "final.job"], 1)
}
