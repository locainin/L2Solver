//! Repository source-file size and `mod.rs` cleanliness checks

use std::{
    fmt, fs,
    path::{Path, PathBuf},
};

/// Maximum line count allowed for any Rust source or test file
pub const MAX_RUST_FILE_LINES: usize = 600;

const CHECKED_ROOTS: &[&str] = &["crates", "xtask", "fuzz"];

const DISALLOWED_MOD_KEYWORDS: &[&str] = &[
    "fn",
    "struct",
    "enum",
    "impl",
    "trait",
    "static",
    "type",
    "union",
    "macro_rules!",
];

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
/// line ceiling and keeps `mod.rs` files strictly to declarations and re-exports
///
/// # Errors
///
/// Returns an error when any directory or file cannot be read, or returns
/// [`StructureError`] when one or more files exceed [`MAX_RUST_FILE_LINES`] or
/// a `mod.rs` file defines items beyond module declarations and re-exports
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
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_start();
        if line.is_empty() || line.starts_with("//") || line.starts_with('#') {
            continue;
        }
        let remainder = strip_leading_qualifiers(line);
        let first_token = remainder
            .split(|ch: char| ch.is_whitespace() || ch == '(' || ch == '<' || ch == '{')
            .next()
            .unwrap_or_default();
        if DISALLOWED_MOD_KEYWORDS.contains(&first_token) {
            let line_number = index + 1;
            violations.push(format!(
                "{}:{line_number}: mod.rs must contain only declarations and re-exports (found `{first_token}`)",
                relative.display()
            ));
        }
    }
}

fn strip_leading_qualifiers(mut line: &str) -> &str {
    if let Some(after_pub) = line.strip_prefix("pub") {
        let trimmed = after_pub.trim_start();
        if let Some(after_paren) = trimmed.strip_prefix('(')
            && let Some((_, rest)) = after_paren.split_once(')')
        {
            line = rest.trim_start();
        } else if after_pub.starts_with(char::is_whitespace) {
            line = trimmed;
        }
    }
    for qualifier in ["async", "unsafe", "const"] {
        if let Some(rest) = line.strip_prefix(qualifier)
            && rest.starts_with(char::is_whitespace)
        {
            // Keep `const` when it introduces an item (`const FOO: ...`) rather than `const fn`
            if qualifier == "const" && !rest.trim_start().starts_with("fn") {
                break;
            }
            line = rest.trim_start();
        }
    }
    line
}
