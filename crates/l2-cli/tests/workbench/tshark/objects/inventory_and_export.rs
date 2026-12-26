use super::*;

#[test]
fn object_profile_collision_limit() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let profile = super::super::super::profile::create_profile(temporary.path(), Some(16_384))?;
    let preferences = read_profile_preferences(&profile)?;
    assert!(
        preferences
            .lines()
            .any(|line| line == "gui.max_export_objects: 16385")
    );
    let verify = super::super::super::profile::verify_effective_preferences;
    assert!(verify(preferences.as_bytes(), &profile).is_ok());
    assert!(verify(preferences.replace("16385", "1000").as_bytes(), &profile).is_err());
    assert!(
        verify(
            super::super::super::profile::PREFERENCES.as_bytes(),
            &profile
        )
        .is_err()
    );
    for invalid in [i32::MAX as u64, u64::MAX] {
        let temporary = tempfile::tempdir()?;
        assert!(
            super::super::super::profile::create_profile(temporary.path(), Some(invalid)).is_err()
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn export_diagnostics() -> Result<(), Box<dyn Error>> {
    let cases = [
        ("", false, false),
        ("tshark: informational message\n", false, false),
        (
            "tshark: The file \"/output/http/object\" could not be created: Permission denied.\n",
            false,
            true,
        ),
        (
            "tshark: An error occurred while writing to the file \"/output/http/object\": Input/output error.\n",
            false,
            true,
        ),
        ("informational tail", true, true),
    ];
    for (diagnostic, truncated, partial) in cases {
        let (temporary, root, protocol) = http_fixture()?;
        let output = ok_stream(diagnostic.as_bytes(), truncated, Vec::new(), false, None);
        let result = resolve_http(
            Ok(output),
            &root,
            &temporary.path().join("snapshot"),
            protocol,
            deadline(),
            Some(&clean_scope()),
        )?;
        let expected = if partial {
            super::super::ObjectExportStatus::Partial
        } else {
            super::super::ObjectExportStatus::Complete
        };
        assert_eq!(
            result.status, expected,
            "{diagnostic:?}, truncated={truncated}"
        );
        if partial && !truncated {
            assert!(
                result
                    .issues
                    .iter()
                    .any(|issue| issue.contains(diagnostic.trim()))
            );
        }
    }
    Ok(())
}

#[test]
fn inventory_interruption() {
    let invalid_type = "TShark returned an unsafe export object type";
    for (output, diagnostic) in [
        (
            "not an inventory\n",
            "TShark did not list its export object types",
        ),
        (
            "Available export object types:\n\n",
            "TShark returned no usable export object types",
        ),
        (
            "Available export object types:\nhttp\ninvalid_type\nftp-data\n",
            invalid_type,
        ),
        (
            "Available export object types:\nhttp\n\ninvalid_type\nftp-data\n",
            invalid_type,
        ),
        (
            "Available export object types:\ninvalid_type\nhttp\n",
            invalid_type,
        ),
        (
            "Available export object types:\nhttp\nUnknown footer!\n",
            invalid_type,
        ),
    ] {
        assert_eq!(
            super::super::parse_types(output)
                .err()
                .map(|error| error.to_string()),
            Some(diagnostic.to_owned()),
            "inventory {output:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn export_completion_invariants() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    // Make one condition fail at a time so no other failure can hide it
    for mode in [
        "complete",
        "root_symlink",
        "protocol_symlink",
        "unsafe",
        "changed",
    ] {
        let temporary = tempfile::tempdir()?;
        let object_root = temporary.path().join("objects");
        let protocol_root = object_root.join("http");
        let actual_root = temporary.path().join("actual");
        if mode == "root_symlink" {
            fs::create_dir_all(actual_root.join("http"))?;
            symlink(&actual_root, &object_root)?;
        } else {
            fs::create_dir(&object_root)?;
            if mode == "protocol_symlink" {
                fs::create_dir(&actual_root)?;
                symlink(&actual_root, &protocol_root)?;
            } else {
                fs::create_dir(&protocol_root)?;
            }
        }
        let mut objects = Vec::new();
        if mode == "changed" {
            let object = protocol_root.join("changed.bin");
            fs::write(&object, b"before")?;
            objects.push(stable_object(&object_root, &object)?);
            // A later rewrite must not remain in the completed export
            fs::write(&object, b"changed after the scan")?;
        }
        let result = resolve_http(
            Ok(ok_stream(b"", false, objects, mode == "unsafe", None)),
            &object_root,
            &temporary.path().join("verified-objects"),
            protocol_root,
            deadline(),
            Some(&clean_scope()),
        )?;

        if mode == "complete" {
            assert_eq!(
                result.status,
                super::super::ObjectExportStatus::Complete,
                "{mode}"
            );
            assert!(result.issues.is_empty(), "{mode}");
        } else {
            assert_eq!(
                result.status,
                super::super::ObjectExportStatus::Partial,
                "{mode}"
            );
            assert_eq!(
                result.issues,
                ["TShark object output contained unsafe or changed entries"],
                "{mode}"
            );
        }
        assert!(result.directories.is_empty(), "{mode}");
    }
    Ok(())
}

#[test]
fn upstream_inventory() -> Result<(), Box<dyn Error>> {
    let output = "tshark: The available export object types for the \"--export-objects\" option are:\n     dicom\n     ftp-data\n     http\n     imf\n     smb\n     tftp\n     x509af\n     zipfile\n";
    assert_eq!(
        super::super::parse_types(output)?,
        [
            "dicom", "ftp-data", "http", "imf", "smb", "tftp", "x509af", "zipfile"
        ]
    );
    Ok(())
}

#[test]
fn large_inventory_order_and_deduplication() -> Result<(), Box<dyn Error>> {
    use std::fmt::Write as _;

    let mut inventory = String::from("Available export object types:\n");
    for number in 0..12_000 {
        writeln!(inventory, "protocol{number:05}")?;
    }
    inventory.push_str("protocol00000\nprotocol06000\nprotocol11999\n");
    let types = super::super::parse_types(&inventory)?;
    assert_eq!(types.len(), 12_000);
    assert_eq!(types.first().map(String::as_str), Some("protocol00000"));
    assert_eq!(types.get(6_000).map(String::as_str), Some("protocol06000"));
    assert_eq!(types.last().map(String::as_str), Some("protocol11999"));
    Ok(())
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
#[test]
fn unsafe_complete_export() -> Result<(), Box<dyn Error>> {
    for mode in ["symlink", "fifo", "hardlink", "nested", "foreign"] {
        let (temporary, object_root, result) = run_fake_export(mode)?;

        assert_eq!(
            result.status,
            super::super::ObjectExportStatus::Partial,
            "{mode}"
        );
        assert!(!result.issues.is_empty(), "{mode}");
        assert_eq!(result.directories.len(), 1, "{mode}");
        let (protocol, directory) = result
            .directories
            .first()
            .ok_or("verified partial directory is missing")?;
        assert_eq!(protocol, "http", "{mode}");
        assert_ne!(directory, &object_root.join("http"), "{mode}");
        assert_eq!(fs::read(directory.join("good.bin"))?, b"safe", "{mode}");
        assert_eq!(fs::read_dir(directory)?.count(), 1, "{mode}");
        assert_eq!(
            fs::read(temporary.path().join("outside.bin"))?,
            b"host secret"
        );
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
#[test]
fn late_regular_object() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root, result) = run_fake_export("valid")?;

    assert_eq!(result.status, super::super::ObjectExportStatus::Complete);
    assert_eq!(result.issues, Vec::<String>::new());
    assert_eq!(result.directories.len(), 1);
    let (protocol, directory) = result
        .directories
        .first()
        .ok_or("verified complete directory is missing")?;
    assert_eq!(protocol, "http");
    assert_ne!(directory, &object_root.join("http"));
    assert_eq!(fs::read(directory.join("good.bin"))?, b"safe");
    Ok(())
}
