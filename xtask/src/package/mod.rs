//! Deterministic, source-only review package creation

#[cfg(unix)]
mod archive;
mod build;
#[cfg(target_os = "linux")]
mod publish;
mod select;

#[cfg(all(test, target_os = "linux"))]
use archive::{build_zip, digest_hex};
#[cfg(all(test, target_os = "linux"))]
use build::publish_review;
pub use build::{
    Entry, MAX_ARCHIVE_BYTES, MAX_FILE_BYTES, MAX_FILES, MAX_SOURCE_BYTES, MAX_TRAVERSAL_ENTRIES,
    PackageError, PackageResult, collect_entries, create_review,
};
pub use select::is_excluded_path;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    include!("../../tests/package/publication.rs");
}
