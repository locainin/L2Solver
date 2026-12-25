#[cfg(unix)]
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use xtask::package::{MAX_FILES, create_review};
use xtask::package::{PackageError, collect_entries, is_excluded_path};

#[test]
fn exclusion_rules_match_private_build_secret_and_capture_paths() {
    for path in [
        "target/debug/app",
        ".git/config",
        "fuzz/corpus/ethernet/input",
        "fuzz/artifacts/crash",
        "docs/evidence/review6/mutants.json",
        "benchmarks/cache/download.zip",
        "benchmarks/results/local-run.json",
        "investigations/private-run/manifest.json",
        "pcap_samples",
        "pcap_samples/local/lab/capture.pcapng",
        "pcap_samples/source.json",
        "tests/pcaps",
        "tests/pcaps/fixture.pcap",
        "tests/pcaps/README.md",
        "review",
        "review/notes.txt",
        "capture.pcap",
        "nested/input.PCAP",
        "one/two/packet.pCaPnG",
        "tests/fixtures/packet.CaP",
        ".agents/session-state",
        ".codex/runtime-state",
        "mutants.out/diff/file",
        "rust_out",
        "review-4.zip",
        "review-4.zip.sha256",
        "docs/profiles/heaptrack-assess-review4.zst",
        "docs/screenshots/heaptrack-assess-review5.png",
        "benchmarks/__pycache__/run.cpython-314.pyc",
        ".pytest_cache/state",
        ".ruff_cache/state",
        ".env",
        "keys/operator.pem",
    ] {
        assert!(is_excluded_path(Path::new(path)), "{path}");
    }
    for path in [
        "crates/l2-core/src/lib.rs",
        "docs/investigations.md",
        "benchmarks/runner/capture.py",
        "tests/fixtures/captures.rs",
        "tests/pcaps.rs",
        "pcap_samples.rs",
        "review.rs",
        "nested/capture.pcap.rs",
        "nested/capture.cap.json",
        "docs/profiles/bloat-review5.txt",
        "docs/reference.zip",
        "docs/profiles/hyperfine-review5.json",
        "docs/screenshots/cli-help-review5.png",
    ] {
        assert!(!is_excluded_path(Path::new(path)), "{path}");
    }
}

#[test]
#[cfg(unix)]
fn capture_files_and_private_directories_are_excluded_from_packages()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    for (relative, body) in [
        ("capture.PCAP", b"root capture".as_slice()),
        ("capture.pcapng", b"root capture"),
        ("capture.CaP", b"root capture"),
        ("tests/pcaps/fixture.pcap", b"fixture capture"),
        ("tests/pcaps/manifest.json", b"{}"),
        ("nested/capture.pCaPnG", b"nested capture"),
        ("nested/input.CAP", b"nested capture"),
        ("pcap_samples/source.json", b"private metadata"),
        ("review/notes.txt", b"private review"),
        ("tests/fixtures/captures.rs", b"// fixture source"),
        ("docs/reference.zip", b"reference archive"),
    ] {
        create_file(&root.path().join(relative), body)?;
    }
    // Excluded directories must not be traversed even when they contain a symlink
    std::os::unix::fs::symlink("missing", root.path().join("review/alias"))?;

    let entries = collect_entries(root.path())?;
    let paths = entries
        .iter()
        .map(|entry| entry.path().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        vec![
            String::from("docs/reference.zip"),
            String::from("tests/fixtures/captures.rs"),
        ]
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn package_skips_secrets_and_sorts() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    create_file(&root.path().join("z.txt"), b"last")?;
    create_file(&root.path().join("a.txt"), b"first")?;
    create_file(&root.path().join(".env"), b"TOKEN=not-for-archive")?;
    let pem = format!(
        "-----BEGIN {label}-----\nZmFrZQ==\n-----END {label}-----",
        label = "PRIVATE KEY"
    );
    create_file(&root.path().join("notes.txt"), pem.as_bytes())?;
    create_file(
        &root.path().join("marker.rs"),
        b"const MARKER: &str = \"-----BEGIN PRIVATE KEY-----\";",
    )?;
    create_file(&root.path().join("config.txt"), b"PASSWORD=super-secret")?;
    create_file(
        &root.path().join("quoted-config.txt"),
        b"PASSWORD=\"quoted-secret\"",
    )?;
    create_file(
        &root.path().join("empty-pw.txt"),
        b"PASSWORD=\nNEXT_VAR=1\n",
    )?;
    create_file(&root.path().join("target/debug/ignored"), b"artifact")?;
    create_file(
        &root.path().join("investigations/private-run/manifest.json"),
        b"local investigation",
    )?;
    create_file(
        &root.path().join("pcap_samples/local/lab/capture.pcapng"),
        b"local capture",
    )?;
    create_file(
        &root.path().join("benchmarks/results/local.json"),
        b"local result",
    )?;
    create_file(
        &root.path().join("docs/screenshots/heaptrack-local.png"),
        b"profile image",
    )?;

    let entries = collect_entries(root.path())?;
    let paths = entries
        .iter()
        .map(|entry| entry.path().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        vec![
            String::from("a.txt"),
            String::from("empty-pw.txt"),
            String::from("marker.rs"),
            String::from("z.txt")
        ]
    );
    assert!(entries.len() < MAX_FILES);
    Ok(())
}

#[test]
#[cfg(unix)]
fn package_collection_rejects_symlinks_and_ancestors() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    create_file(&root.path().join("source.txt"), b"source")?;
    std::os::unix::fs::symlink(
        root.path().join("source.txt"),
        root.path().join("alias.txt"),
    )?;
    assert!(matches!(
        collect_entries(root.path()),
        Err(PackageError::Symlink(_))
    ));

    let parent_root = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    create_file(&outside.path().join("workspace/source.txt"), b"outside")?;
    std::os::unix::fs::symlink(outside.path(), parent_root.path().join("linked"))?;
    assert!(matches!(
        collect_entries(parent_root.path()),
        Err(PackageError::Symlink(path)) if path == parent_root.path().join("linked")
    ));
    assert!(matches!(
        collect_entries(&parent_root.path().join("linked/workspace")),
        Err(PackageError::Symlink(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn package_collection_fifo_without_blocking() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let fifo = root.path().join("named-pipe");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )?;

    let (sender, receiver) = mpsc::channel();
    let worker_root = root.path().to_owned();
    std::thread::spawn(move || {
        let _ = sender.send(collect_entries(&worker_root));
    });
    let result = receiver
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| std::io::Error::other("FIFO inspection blocked"))?;
    assert!(matches!(
        result,
        Err(PackageError::SpecialFile(path)) if path == fifo
    ));
    Ok(())
}

#[test]
#[cfg(unix)]
fn unicode_names_use_utf8_headers() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let name = "café.txt";
    create_file(&root.path().join(name), b"unicode")?;

    let package = create_review(root.path(), 7)?;
    let archive = fs::read(&package.archive)?;
    let Some((local_flags, local_name)) = zip_header(&archive, [0x50, 0x4b, 0x03, 0x04], 6, 26, 30)
    else {
        return Err(std::io::Error::other("local ZIP header missing").into());
    };
    let Some((central_flags, central_name)) =
        zip_header(&archive, [0x50, 0x4b, 0x01, 0x02], 8, 28, 46)
    else {
        return Err(std::io::Error::other("central ZIP header missing").into());
    };
    assert_eq!(local_flags & 0x0800, 0x0800);
    assert_eq!(central_flags & 0x0800, 0x0800);
    assert_eq!(local_name, name.as_bytes());
    assert_eq!(central_name, name.as_bytes());
    Ok(())
}

#[test]
#[cfg(unix)]
fn review_package_repeatable_refuses_overwrite() -> Result<(), Box<dyn std::error::Error>> {
    let first_root = tempfile::tempdir()?;
    let second_root = tempfile::tempdir()?;
    for root in [first_root.path(), second_root.path()] {
        create_file(&root.join("b.txt"), b"second")?;
        create_file(&root.join("a.txt"), b"first")?;
    }

    let first = create_review(first_root.path(), 5)?;
    let second = create_review(second_root.path(), 5)?;
    assert_eq!(fs::read(&first.archive)?, fs::read(&second.archive)?);
    assert_eq!(fs::read(&first.checksum)?, fs::read(&second.checksum)?);
    assert_eq!(fs::read(&first.manifest)?, fs::read(&second.manifest)?);
    assert!(matches!(
        create_review(first_root.path(), 5),
        Err(PackageError::ExistingOutput(_))
    ));
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn package_collection_reports_unsupported_platform() {
    assert!(matches!(
        collect_entries(Path::new(".")),
        Err(PackageError::UnsupportedPlatform)
    ));
}

#[cfg(unix)]
fn create_file(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    Ok(())
}

#[cfg(unix)]
fn zip_header(
    archive: &[u8],
    signature: [u8; 4],
    flags_offset: usize,
    name_length_offset: usize,
    name_offset: usize,
) -> Option<(u16, Vec<u8>)> {
    let header_offset = archive
        .windows(signature.len())
        .position(|window| window == signature.as_slice())?;
    let flags_start = header_offset.checked_add(flags_offset)?;
    let flags_end = flags_start.checked_add(2)?;
    let flags = u16::from_le_bytes(archive.get(flags_start..flags_end)?.try_into().ok()?);
    let name_length_start = header_offset.checked_add(name_length_offset)?;
    let name_length_end = name_length_start.checked_add(2)?;
    let name_length = usize::from(u16::from_le_bytes(
        archive
            .get(name_length_start..name_length_end)?
            .try_into()
            .ok()?,
    ));
    let name_start = header_offset.checked_add(name_offset)?;
    let name_end = name_start.checked_add(name_length)?;
    Some((flags, archive.get(name_start..name_end)?.to_vec()))
}
