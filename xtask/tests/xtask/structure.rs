use std::{fs, path::Path};
use xtask::structure::{MAX_RUST_FILE_LINES, StructureError, check};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn structure_error(root: &Path) -> TestResult<Box<StructureError>> {
    check(root)
        .err()
        .ok_or("expected a structure violation")?
        .downcast::<StructureError>()
}

fn module_fixture(source: &str) -> TestResult<tempfile::TempDir> {
    let root = tempfile::tempdir()?;
    let src = root.path().join("crates/demo/src");
    fs::create_dir_all(&src)?;
    fs::write(src.join("mod.rs"), source)?;
    Ok(root)
}

#[test]
fn repository_satisfies_structure_policy() -> TestResult {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .ok_or("xtask manifest directory has no workspace parent")?;
    check(root)
}

#[test]
fn reports_size_and_item_violations_together() -> TestResult {
    let temp = module_fixture("//! Clean header\nmod big;\npub use big::*;\nfn helper() {}\n")?;
    let src = temp.path().join("crates/demo/src");

    let at_limit = "// line\n".repeat(MAX_RUST_FILE_LINES);
    fs::write(src.join("at_limit.rs"), &at_limit)?;
    fs::write(src.join("big.rs"), format!("{at_limit}// final line"))?;
    let err = structure_error(temp.path())?;
    let [size, item] = err.violations() else {
        return Err(format!("expected size and item violations, got {err}").into());
    };
    assert!(
        size.contains("big.rs") && size.contains("exceeds limit"),
        "{size}"
    );
    assert!(
        item.contains("mod.rs:4:") && item.contains("`fn`"),
        "{item}"
    );
    Ok(())
}

#[test]
fn allows_declarations_and_ignores_item_text_in_literals() -> TestResult {
    let temp = module_fixture(
        r##"/*!
fn example() {}
/* struct Nested; */
*/
#[path = "other.rs"]
mod sub;
pub(crate) use sub::{A, B};
pub const LIMIT: usize = 42;
const TEXT: &str = "example
fn helper() {}
";
const RAW: &str = r#"quotes " /* here
struct Fake;"#;
"##,
    )?;
    check(temp.path())
}

#[test]
fn rejects_functions_with_attributes_and_qualifiers() -> TestResult {
    let temp = module_fixture(
        r#"pub const fn first() {}
pub extern "C" fn second() {}
pub const unsafe fn third() {}
#[inline] pub fn fourth() {}
pub(crate)
async fn fifth() {}"#,
    )?;
    let err = structure_error(temp.path())?;
    let lines = [1, 2, 3, 4, 6];
    assert_eq!(err.violations().len(), lines.len());
    for (message, line) in err.violations().iter().zip(lines) {
        assert!(
            message.contains(&format!("mod.rs:{line}:")) && message.contains("`fn`"),
            "{message}"
        );
    }
    Ok(())
}

#[test]
fn rejects_inline_modules_macros_and_same_line_items() -> TestResult {
    let temp = module_fixture(
        "mod nested { fn hidden() {} }\nmod sub; struct Extra;\ninclude!(\"code.rs\");\n",
    )?;
    let err = structure_error(temp.path())?;
    assert_eq!(err.violations().len(), 3);
    for (line, message) in (1..).zip(err.violations()) {
        assert!(message.contains(&format!("mod.rs:{line}:")), "{message}");
    }
    Ok(())
}

#[test]
fn reports_unparseable_module_with_location() -> TestResult {
    let temp = module_fixture("mod sub;\npub use {")?;
    let err = structure_error(temp.path())?;
    let [message] = err.violations() else {
        return Err("expected one syntax error".into());
    };
    assert!(message.contains("crates/demo/src/mod.rs:2:"), "{message}");
    Ok(())
}
