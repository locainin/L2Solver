//! Build a mandatory, descriptor-bound sandbox for each offline `TShark` process

mod policy;

pub(super) use policy::check_privileges;
#[cfg(target_os = "linux")]
pub(super) use policy::trusted_system_executable;

#[cfg(all(test, target_os = "linux"))]
use policy::check_status;
#[cfg(target_os = "linux")]
use policy::seccomp_filter;

use super::secure_files::{VerifiedExecutable, Workspace};
use l2_workbench::job::ResourcePlan;
use std::{ffi::OsString, fs::File, io, path::PathBuf, time::Instant};

#[cfg(target_os = "linux")]
use {
    super::secure_files::descriptor_source,
    std::{
        ffi::OsStr,
        io::Write,
        os::unix::ffi::{OsStrExt, OsStringExt},
        path::Path,
    },
};

#[cfg(all(test, target_os = "linux"))]
#[path = "../../../tests/workbench/tshark/sandbox.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../../tests/workbench/tshark/sandbox_bridge.rs"]
mod bridge_tests;

#[cfg(target_os = "linux")]
const BRIDGE: &str = concat!(
    "shopt -s failglob || exit 126; ",
    "for fd in /proc/self/fd/*; do ",
    "fd=${fd##*/}; [[ $fd =~ ^[0-9]+$ ]] || exit 126; ",
    "if (( fd >= 3 )); then exec {fd}<&- || exit 126; fi; done; ",
    "exec 3<\"$1\" 4<\"$2\" 5<\"$3\" || exit 126; ",
    "if [[ -n $4 ]]; then exec 6<\"$4\" || exit 126; fi; ",
    "if [[ -n $5 ]]; then exec 7<\"$5\" || exit 126; fi; ",
    "if [[ -n $6 ]]; then exec 8<\"$6\" || exit 126; fi; ",
    "if [[ $7 == 1 ]]; then exec 9>&1 || exit 126; fi; ",
    "output=$7; shift 7; ",
    "if [[ $output != 1 ]]; then ",
    "\"$@\" </dev/null & child=$!; ",
    "wait \"$child\"; status=$?; ",
    "exec 1>&- 2>&-; ",
    "IFS= read -r || :; exit \"$status\"; fi; ",
    "\"$@\" <&0 & child=$!; ",
    "wait \"$child\"; status=$?; ",
    "printf 'L2_EXPORT_DONE:%d\\n' \"$status\" || exit 126; ",
    "exec 1>&- 9>&- 2>/dev/null || exit 126; ",
    "IFS= read -r || :; exit 0",
);

#[cfg(target_os = "linux")]
const OUTPUT_BOOTSTRAP: &str = concat!(
    "printf 'L2_EXPORT_READY\\n' || exit 126; ",
    "IFS= read -r reply || exit 126; ",
    "[[ $reply == L2_EXPORT_GO ]] || exit 126; ",
    "exec </dev/null >/dev/null || exit 126; ",
    "exec \"$@\"",
);

#[cfg(target_os = "linux")]
pub(super) const BWRAP_OPTIONS: &[&str] = &[
    "--unshare-user",
    "--unshare-pid",
    "--unshare-net",
    "--unshare-ipc",
    "--unshare-uts",
    "--disable-userns",
    "--uid",
    "65534",
    "--gid",
    "65534",
    "--cap-drop",
    "ALL",
    "--new-session",
    "--die-with-parent",
    "--as-pid-1",
    "--clearenv",
    "--setenv",
    "PATH",
    "/usr/bin:/bin",
    "--ro-bind",
    "/usr",
    "/usr",
    "--ro-bind",
    "/bin",
    "/bin",
    "--ro-bind-try",
    "/lib",
    "/lib",
    "--ro-bind-try",
    "/lib64",
    "/lib64",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--dir",
    "/tool",
];

// Re-arm the parent-death signal inside the sandbox after leaving Bubblewrap
// Keep the target as PID 1 so its exit also terminates detached writers
#[cfg(target_os = "linux")]
pub(super) const BWRAP_TARGET: &[&str] = &["--", "/usr/bin/setpriv", "--pdeathsig", "KILL", "--"];

/// Own the trusted files used to prepare every sandboxed invocation
pub(super) struct Sandbox {
    #[cfg(target_os = "linux")]
    plan: ResourcePlan,
    #[cfg(target_os = "linux")]
    deadline: Instant,
    #[cfg(target_os = "linux")]
    workspace: File,
    #[cfg(target_os = "linux")]
    workspace_path: PathBuf,
    #[cfg(target_os = "linux")]
    executable: File,
    #[cfg(target_os = "linux")]
    capture: Option<File>,
    #[cfg(target_os = "linux")]
    keylog: Option<File>,
    #[cfg(target_os = "linux")]
    shell: File,
    #[cfg(target_os = "linux")]
    bubblewrap: File,
    #[cfg(target_os = "linux")]
    filter: File,
}

/// Hold the descriptors until the launched process and its sandbox have exited
pub(super) struct Launch {
    pub(super) executable: PathBuf,
    pub(super) arguments: Vec<OsString>,
    pub(super) environment: Vec<(OsString, OsString)>,
    #[cfg(target_os = "linux")]
    pub(super) handles: Vec<File>,
    #[cfg(target_os = "linux")]
    pub(super) scope: Option<super::resource_scope::Gate>,
    #[cfg(target_os = "linux")]
    pub(super) output_bootstrap: bool,
    #[cfg(target_os = "linux")]
    pub(super) output_storage: Option<super::output_storage::OutputStorage>,
}

impl Sandbox {
    /// Pin the launcher, target, workspace, and optional input files
    pub(super) fn new(
        workspace: &Workspace,
        executable: &VerifiedExecutable,
        capture: Option<&File>,
        keylog: Option<&File>,
        plan: &ResourcePlan,
        deadline: Instant,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            check_privileges()?;
            let shell = trusted_system_executable(Path::new("/usr/bin/bash"))?;
            let bubblewrap = trusted_system_executable(Path::new("/usr/bin/bwrap"))?;
            // The anonymous filter is bound to the held workspace, not a replaceable name
            let mut filter = tempfile::tempfile_in(descriptor_source(&workspace.handle)?)?;
            filter.write_all(&seccomp_filter()?)?;
            Ok(Self {
                plan: *plan,
                deadline,
                workspace: workspace.handle.try_clone()?,
                workspace_path: workspace.path().to_owned(),
                executable: executable.file.try_clone()?,
                capture: capture.map(File::try_clone).transpose()?,
                keylog: keylog.map(File::try_clone).transpose()?,
                shell,
                bubblewrap,
                filter,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (workspace, executable, capture, keylog, plan, deadline);
            Err(unsupported())
        }
    }

    /// Build a launch with private, bounded output and pinned mount sources
    pub(super) fn command(
        &self,
        arguments: &[OsString],
        environment: &[(OsString, OsString)],
        output: Option<&[String]>,
    ) -> io::Result<Launch> {
        #[cfg(target_os = "linux")]
        {
            check_privileges()?;
            let mut handles = Vec::new();
            let shell = held_source(&mut handles, &self.shell)?;
            let bubblewrap = held_source(&mut handles, &self.bubblewrap)?;
            let filter = held_source(&mut handles, &self.filter)?;
            let workspace = held_source(&mut handles, &self.workspace)?;
            let executable = held_source(&mut handles, &self.executable)?;
            let capture = self
                .capture
                .as_ref()
                .map(|file| held_source(&mut handles, file))
                .transpose()?;
            let keylog = self
                .keylog
                .as_ref()
                .map(|file| held_source(&mut handles, file))
                .transpose()?;
            // Clear inherited handles before opening only the sources this launch needs
            let mut command: Vec<OsString> =
                ["--noprofile", "--norc", "-c", BRIDGE, "l2solver-sandbox"]
                    .into_iter()
                    .map(OsString::from)
                    .collect();
            command.push(filter.into_os_string());
            command.push(workspace.into_os_string());
            command.push(executable.into_os_string());
            for source in [&capture, &keylog] {
                command.push(
                    source
                        .as_ref()
                        .map_or_else(OsString::new, |path| path.as_os_str().to_owned()),
                );
            }
            command.push(if output.is_some() {
                shell.as_os_str().to_owned()
            } else {
                OsString::new()
            });
            command.push(OsString::from(if output.is_some() { "1" } else { "0" }));
            command.push(bubblewrap.into_os_string());
            command.extend(BWRAP_OPTIONS.iter().map(OsString::from));
            self.append_mounts(&mut command, output, capture.is_some(), keylog.is_some())?;
            self.append_environment(&mut command, environment, output.is_some());
            self.append_target(&mut command, arguments, output.is_some());
            let launch = Launch {
                executable: shell,
                arguments: command,
                // No caller-controlled environment reaches the pre-sandbox shell or bwrap
                environment: Vec::new(),
                handles,
                scope: None,
                output_bootstrap: output.is_some(),
                output_storage: None,
            };
            self.scope_launch(launch)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (arguments, environment, output);
            Err(unsupported())
        }
    }

    #[cfg(target_os = "linux")]
    fn scope_launch(&self, launch: Launch) -> io::Result<Launch> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TShark sandbox deadline expired",
            ));
        }
        let limits = self.plan.limits();
        super::resource_scope::ResourceScope::new(
            limits.child_memory_bytes,
            limits.child_swap_bytes,
            limits.child_tasks,
            remaining,
        )?
        .wrap(launch)
    }

    #[cfg(target_os = "linux")]
    fn append_target(&self, command: &mut Vec<OsString>, arguments: &[OsString], output: bool) {
        command.extend(
            ["--chdir", "/work", "--seccomp", "3"]
                .into_iter()
                .chain(BWRAP_TARGET.iter().copied())
                .map(OsString::from),
        );
        if output {
            command.extend(
                [
                    "/tool/bootstrap",
                    "--noprofile",
                    "--norc",
                    "-c",
                    OUTPUT_BOOTSTRAP,
                    "l2solver-object-export",
                ]
                .into_iter()
                .map(OsString::from),
            );
        }
        command.push(OsString::from("/tool/tshark"));
        command.extend(
            arguments
                .iter()
                .map(|argument| self.map_argument(argument, output)),
        );
    }

    #[cfg(target_os = "linux")]
    fn append_mounts(
        &self,
        command: &mut Vec<OsString>,
        output: Option<&[String]>,
        capture: bool,
        keylog: bool,
    ) -> io::Result<()> {
        let limits = self.plan.limits();
        append_tmpfs(command, "/tmp", limits.tmpfs_bytes.get(), "1777");
        append_tmpfs(command, "/dev/shm", limits.shm_bytes.get(), "1777");
        append_bind(command, "--ro-bind-fd", "4", "/work");
        append_bind(command, "--ro-bind-fd", "5", "/tool/tshark");
        if capture {
            append_bind(command, "--ro-bind-fd", "6", "/work/capture.bin");
        }
        if keylog {
            append_bind(command, "--ro-bind-fd", "7", "/work/tls-keylog.txt");
        }
        if let Some(protocols) = output {
            if protocols
                .iter()
                .any(|protocol| !super::objects::valid_type(protocol))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid output protocol",
                ));
            }
            append_tmpfs(command, "/output", limits.object_bytes.get(), "0700");
            for protocol in protocols {
                command.extend([
                    OsString::from("--dir"),
                    OsString::from(format!("/output/{protocol}")),
                ]);
            }
            append_bind(command, "--ro-bind-fd", "8", "/tool/bootstrap");
            command.extend([OsString::from("--json-status-fd"), OsString::from("9")]);
        }
        // The implicit root and device mounts must not provide spare writable space
        command.extend(
            ["--remount-ro", "/", "--remount-ro", "/dev"]
                .into_iter()
                .map(OsString::from),
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn append_environment(
        &self,
        command: &mut Vec<OsString>,
        environment: &[(OsString, OsString)],
        output: bool,
    ) {
        for (name, value) in environment {
            let value = if ["TMPDIR", "TMP", "TEMP"]
                .iter()
                .any(|candidate| name.as_os_str() == OsStr::new(candidate))
            {
                OsString::from("/tmp")
            } else {
                self.map_argument(value, output)
            };
            command.extend([OsString::from("--setenv"), name.clone(), value]);
        }
    }

    #[cfg(target_os = "linux")]
    fn map_argument(&self, argument: &OsStr, output: bool) -> OsString {
        let bytes = argument.as_bytes();
        if let Some(mapped) = self.map_path(bytes, output) {
            return OsString::from_vec(mapped);
        }
        // TShark embeds paths after a preference colon or an export protocol comma
        let prefix_length = if bytes.starts_with(b"tls.keylog_file:") {
            Some(b"tls.keylog_file:".len())
        } else {
            bytes
                .iter()
                .position(|byte| *byte == b',')
                .map(|index| index + 1)
        };
        if let Some(index) = prefix_length {
            let (prefix, path) = bytes.split_at(index);
            if let Some(mapped) = self.map_path(path, output) {
                let mut value = prefix.to_vec();
                value.extend_from_slice(&mapped);
                return OsString::from_vec(value);
            }
        }
        argument.to_owned()
    }

    #[cfg(target_os = "linux")]
    fn map_path(&self, path: &[u8], output: bool) -> Option<Vec<u8>> {
        let suffix = path.strip_prefix(self.workspace_path.as_os_str().as_bytes())?;
        if suffix.first().is_some_and(|byte| *byte != b'/') {
            return None;
        }
        if output
            && let Some(export_suffix) = suffix.strip_prefix(b"/export-objects")
            && export_suffix.first().is_none_or(|byte| *byte == b'/')
        {
            let mut mapped = b"/output".to_vec();
            mapped.extend_from_slice(export_suffix);
            return Some(mapped);
        }
        let mut mapped = b"/work".to_vec();
        mapped.extend_from_slice(suffix);
        Some(mapped)
    }
}

#[cfg(target_os = "linux")]
fn held_source(handles: &mut Vec<File>, file: &File) -> io::Result<PathBuf> {
    let held = file.try_clone()?;
    let source = descriptor_source(&held)?;
    handles.push(held);
    Ok(source)
}

#[cfg(target_os = "linux")]
fn append_bind(arguments: &mut Vec<OsString>, option: &str, source: &str, destination: &str) {
    arguments.extend([
        OsString::from(option),
        OsString::from(source),
        OsString::from(destination),
    ]);
}

#[cfg(target_os = "linux")]
fn append_tmpfs(arguments: &mut Vec<OsString>, destination: &str, size: u64, mode: &str) {
    arguments.extend([
        OsString::from("--size"),
        OsString::from(size.to_string()),
        OsString::from("--perms"),
        OsString::from(mode),
        OsString::from("--tmpfs"),
        OsString::from(destination),
    ]);
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "mandatory TShark sandbox is unavailable",
    )
}
