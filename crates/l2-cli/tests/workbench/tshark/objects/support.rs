use super::*;

pub(super) fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[cfg(unix)]
pub(super) fn http_fixture() -> Result<(tempfile::TempDir, PathBuf, PathBuf), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().join("objects");
    let protocol = root.join("http");
    fs::create_dir_all(&protocol)?;
    Ok((temporary, root, protocol))
}

pub(super) fn read_profile_preferences(
    profile: &super::super::super::profile::Profile,
) -> Result<String, Box<dyn Error>> {
    let config = super::super::super::profile::profile_environment(profile)
        .into_iter()
        .find(|(name, _)| name == "WIRESHARK_CONFIG_DIR")
        .map(|(_, value)| PathBuf::from(value))
        .ok_or("profile configuration directory missing")?;
    Ok(fs::read_to_string(
        config
            .join("profiles")
            .join(super::super::super::profile::PROFILE)
            .join("preferences"),
    )?)
}

#[cfg(unix)]
pub(super) fn clean_scope() -> ScopeReceipt {
    ScopeReceipt {
        memory_max_bytes: 4,
        memory_high_bytes: 3,
        swap_max_bytes: 0,
        tasks_max: 2,
        effective_memory_max_bytes: 4,
        effective_memory_high_bytes: 3,
        effective_swap_max_bytes: 0,
        effective_tasks_max: 2,
        usage: Some(ScopeUsage {
            memory_peak_bytes: None,
            tasks_peak: None,
            memory_events: Some(l2_workbench::job::CgroupMemoryEvents::default()),
            tasks_max_events: Some(0),
            observed_after_stop: true,
            observed_while_frozen: false,
        }),
    }
}

#[cfg(unix)]
pub(super) fn ok_stream(
    stderr: &[u8],
    stderr_truncated: bool,
    objects: Vec<StableObject>,
    unsafe_entries: bool,
    scope: Option<ScopeReceipt>,
) -> super::super::process::StreamOutput {
    use std::os::unix::process::ExitStatusExt;

    super::super::process::StreamOutput {
        stderr: stderr.to_vec(),
        stderr_truncated,
        status: std::process::ExitStatus::from_raw(0),
        object_usage: super::super::ObjectExportUsage::default(),
        objects,
        unsafe_entries,
        scope,
    }
}

#[cfg(unix)]
pub(super) fn resolve_http(
    output: Result<super::super::process::StreamOutput, super::super::process::ProcessError>,
    root: &Path,
    snapshot: &Path,
    protocol: PathBuf,
    limit_deadline: Instant,
    scope: Option<&ScopeReceipt>,
) -> Result<super::super::ResolvedObjectExport, Box<dyn Error>> {
    super::super::resolve_object_export(
        output,
        root,
        snapshot,
        &[(String::from("http"), protocol)],
        limit_deadline,
        None,
        scope,
    )
}

#[cfg(unix)]
pub(super) fn stable_object(root: &Path, path: &Path) -> Result<StableObject, Box<dyn Error>> {
    let relative_path = path.strip_prefix(root)?.to_owned();
    let metadata = fs::symlink_metadata(path)?;
    let snapshot = ObjectFileSnapshot::from_metadata(&metadata)
        .ok_or("fixture must be a private regular file")?;
    Ok(StableObject {
        relative_path,
        snapshot,
    })
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn run_fake_export(
    mode: &str,
) -> Result<
    (
        tempfile::TempDir,
        PathBuf,
        super::super::ResolvedObjectExport,
    ),
    Box<dyn Error>,
> {
    use std::ffi::OsString;

    let (temporary, object_root, protocol_root) = http_fixture()?;
    let outside = temporary.path().join("outside.bin");
    fs::write(&outside, b"host secret")?;
    let script = r#"
        printf safe > "$OUTPUT_DIR/good.bin"
        case "$MODE" in
            symlink) ln -s "$OUTSIDE" "$OUTPUT_DIR/unsafe" ;;
            fifo) mkfifo "$OUTPUT_DIR/unsafe" ;;
            hardlink) ln "$OUTSIDE" "$OUTPUT_DIR/unsafe" ;;
            nested) mkdir "$OUTPUT_DIR/nested"; printf hidden > "$OUTPUT_DIR/nested/unsafe" ;;
            foreign) mkdir "$OUTPUT_ROOT/other"; printf hidden > "$OUTPUT_ROOT/other/unsafe" ;;
            valid) ;;
            *) exit 1 ;;
        esac
        exit 0
    "#;
    let output = super::super::process::run_streaming(
        Path::new("/bin/sh"),
        &[OsString::from("-c"), OsString::from(script)],
        &[
            (OsString::from("MODE"), OsString::from(mode)),
            (
                OsString::from("OUTPUT_DIR"),
                protocol_root.as_os_str().to_owned(),
            ),
            (
                OsString::from("OUTPUT_ROOT"),
                object_root.as_os_str().to_owned(),
            ),
            (OsString::from("OUTSIDE"), outside.as_os_str().to_owned()),
        ],
        super::super::StreamingPolicy {
            stderr_maximum: 1024,
            deadline: deadline(),
            object_root: &object_root,
            protocol_directory_count: 1,
            object_budget: super::super::ObjectExportBudget {
                temporary_bytes: 1024,
                temporary_files: 10,
            },
            job: None,
        },
    );
    let result = resolve_http(
        output,
        &object_root,
        &temporary.path().join("verified-objects"),
        protocol_root,
        deadline(),
        Some(&clean_scope()),
    )?;
    Ok((temporary, object_root, result))
}
