//! Shared checks for artifact names and digest tokens

#[cfg(any(feature = "workbench", feature = "playbook"))]
pub fn is_safe_flat_file_name(file_name: &str) -> bool {
    !file_name.is_empty()
        && !matches!(file_name, "." | "..")
        && !file_name.contains(['/', '\\'])
        && !file_name.chars().any(char::is_control)
}

/// Return whether `value` is a canonical 64-character lowercase hexadecimal SHA-256 digest
pub fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
