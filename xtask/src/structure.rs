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
/// line ceiling and keeps `mod.rs` files limited to module declarations,
/// re-exports, and constant definitions
///
/// # Errors
///
/// Returns an error when any directory or file cannot be read, or returns
/// [`StructureError`] when one or more files exceed [`MAX_RUST_FILE_LINES`] or
/// a `mod.rs` file defines functions, types, `impl` blocks, statics, or macros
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
    let mut block_comment_depth: usize = 0;
    for (index, raw_line) in text.lines().enumerate() {
        let stripped = strip_comments(raw_line, &mut block_comment_depth);
        let line = stripped.trim_start();
        if line.is_empty() || line.starts_with('#') {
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
                "{}:{line_number}: mod.rs must not define `{first_token}` items",
                relative.display()
            ));
        }
    }
}

/// Remove line comments (`//`) and nested Rust block comments (`/* ... */`) from one line
fn strip_comments(line: &str, block_depth: &mut usize) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut idx = 0;
    let mut in_string = false;
    let mut escaped = false;
    while idx < bytes.len() {
        let current = bytes.get(idx).copied();
        let next = bytes.get(idx + 1).copied();
        if *block_depth > 0 {
            if current == Some(b'/') && next == Some(b'*') {
                *block_depth += 1;
                idx += 2;
            } else if current == Some(b'*') && next == Some(b'/') {
                *block_depth -= 1;
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        if in_string {
            if let Some(ch) = line.get(idx..).and_then(|s| s.chars().next()) {
                out.push(ch);
                idx += ch.len_utf8();
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
            } else {
                break;
            }
            continue;
        }
        if current == Some(b'/') && next == Some(b'/') {
            break;
        }
        if current == Some(b'/') && next == Some(b'*') {
            *block_depth += 1;
            idx += 2;
            continue;
        }
        if let Some(ch) = line.get(idx..).and_then(|s| s.chars().next()) {
            if ch == '"' {
                in_string = true;
            }
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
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
