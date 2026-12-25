use std::{fs, path::Path};
use xtask::structure::{MAX_RUST_FILE_LINES, StructureError, check};

#[test]
fn repository_satisfies_structure_policy() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .ok_or("xtask manifest directory has no workspace parent")?;
    check(root)
}

#[test]
fn rejects_oversized_rust_files_and_code_in_mod_rs() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let src = temp.path().join("crates/demo/src");
    fs::create_dir_all(&src)?;

    let oversized = "// line\n".repeat(MAX_RUST_FILE_LINES + 1);
    fs::write(src.join("big.rs"), oversized)?;
    fs::write(
        src.join("mod.rs"),
        "//! Clean header\nmod big;\npub use big::*;\nfn helper() {}\n",
    )?;

    let err = check(temp.path())
        .err()
        .ok_or("expected structure check to fail")?;
    let structure_err = err
        .downcast_ref::<StructureError>()
        .ok_or("expected StructureError")?;
    assert_eq!(structure_err.violations().len(), 2);
    assert!(
        structure_err
            .violations()
            .iter()
            .any(|msg| msg.contains("big.rs") && msg.contains("exceeds limit"))
    );
    assert!(
        structure_err
            .violations()
            .iter()
            .any(|msg| msg.contains("mod.rs:4") && msg.contains("`fn`"))
    );
    Ok(())
}
