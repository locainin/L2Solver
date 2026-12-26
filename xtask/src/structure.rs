//! Repository source-file size and `mod.rs` cleanliness checks

use proc_macro2::Span;
use std::{
    fmt, fs,
    path::{Path, PathBuf},
};
use syn::{Item, spanned::Spanned};

/// Maximum line count allowed for any Rust source or test file
pub const MAX_RUST_FILE_LINES: usize = 600;

const CHECKED_ROOTS: &[&str] = &["crates", "xtask", "fuzz"];

/// Structural violations detected across repository Rust files
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StructureError {
    violations: Vec<String>,
}

impl StructureError {
    /// Human-readable violation messages in deterministic sorted order
    #[must_use]
    pub fn violations(&self) -> &[String] {
        &self.violations
    }
}

impl fmt::Display for StructureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "repository structure check found {} violation(s):",
            self.violations.len()
        )?;
        for violation in &self.violations {
            writeln!(formatter, "  - {violation}")?;
        }
        Ok(())
    }
}

impl std::error::Error for StructureError {}

/// Verify every Rust file under `crates/`, `xtask/`, and `fuzz/` satisfies the
/// line ceiling and keeps `mod.rs` files limited to module declarations,
/// imports, re-exports, and constant definitions
///
/// # Errors
///
/// Returns an error when any directory or file cannot be read, or returns
/// [`StructureError`] when one or more files exceed [`MAX_RUST_FILE_LINES`] or
/// a `mod.rs` file cannot be parsed or contains a disallowed item
pub fn check(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut violations = Vec::new();
    let mut files = Vec::new();
    for subdir in CHECKED_ROOTS {
        let dir = root.join(subdir);
        if dir.is_dir() {
            collect_rust_files(&dir, &mut files)?;
        }
    }
    files.sort();
    for path in files {
        let relative = path.strip_prefix(root).unwrap_or(&path);
        let text = fs::read_to_string(&path)?;
        let line_count = text.lines().count();
        if line_count > MAX_RUST_FILE_LINES {
            violations.push(format!(
                "{}: {line_count} lines exceeds limit of {MAX_RUST_FILE_LINES}",
                relative.display()
            ));
        }
        if path.file_name().is_some_and(|name| name == "mod.rs") {
            check_mod_file(relative, &text, &mut violations);
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(Box::new(StructureError { violations }))
    }
}

fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            if entry.file_name() == "target" {
                continue;
            }
            collect_rust_files(&path, out)?;
        } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn check_mod_file(relative: &Path, text: &str, violations: &mut Vec<String>) {
    let mut report = |span: Span, message: &str| {
        violations.push(format!(
            "{}:{}: {message}",
            relative.display(),
            span.start().line
        ));
    };
    // Parse the complete file so attributes, comments and multiline literals keep their Rust meaning
    let file = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => {
            report(error.span(), &format!("cannot parse mod.rs: {error}"));
            return;
        }
    };

    for item in file.items {
        match item {
            Item::Use(_) | Item::Const(_) => {}
            Item::Mod(module) if module.content.is_none() => {}
            Item::Mod(module) => report(
                module.mod_token.span,
                "move inline modules to a separate file",
            ),
            Item::Fn(function) => report(
                function.sig.fn_token.span,
                "mod.rs must not define `fn` items",
            ),
            other => report(
                other.span(),
                "mod.rs may contain only external module declarations, imports, re-exports and constants",
            ),
        }
    }
}
