//! Privilege checks, launcher ownership checks, and Linux seccomp BPF policy

use super::unsupported;
use std::io;

#[cfg(target_os = "linux")]
use {
    super::super::secure_files::{VerifiedExecutable, open_proc_directory, open_proc_file},
    rustix::fs,
    std::{fs::File, io::Read, path::Path},
};

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const BLOCKED_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_connect,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    libc::SYS_setsockopt,
    libc::SYS_getsockopt,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_setns,
    libc::SYS_unshare,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_bpf,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
];

/// Reject root, inconsistent credentials, and any permitted, effective, or ambient capability
///
/// Inheritable-only bits (such as `CAP_WAKE_ALARM` in systemd user sessions) grant no privileges
/// when permitted, effective, and ambient sets are empty and launchers carry no file capabilities
pub(in crate::workbench::tshark) fn check_privileges() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        const MAX_STATUS_BYTES: u64 = 65_536;
        let proc_directory = open_proc_directory(
            Path::new("/proc"),
            "mandatory TShark sandbox is unavailable",
        )?;
        // thread-self reports the exact calling thread even if another thread changed credentials
        let status = open_proc_file(
            &proc_directory,
            Path::new("thread-self/status"),
            io::ErrorKind::Unsupported,
            "mandatory TShark sandbox is unavailable",
        )?;
        let mut contents = String::new();
        status
            .take(MAX_STATUS_BYTES)
            .read_to_string(&mut contents)?;
        check_status(&contents)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(unsupported())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn check_status(status: &str) -> io::Result<()> {
    let mut fields = [None; 6];
    let names = ["Uid", "Gid", "CapInh", "CapPrm", "CapEff", "CapAmb"];
    for line in status.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if let Some(index) = names.iter().position(|candidate| *candidate == name) {
            let slot = fields.get_mut(index).ok_or_else(invalid_status)?;
            if slot.replace(value.trim()).is_some() {
                return Err(invalid_status());
            }
        }
    }
    let [
        Some(uid),
        Some(gid),
        Some(inheritable),
        Some(permitted),
        Some(effective),
        Some(ambient),
    ] = fields
    else {
        return Err(invalid_status());
    };
    check_ids(uid)?;
    check_ids(gid)?;
    // Inheritable bits alone cannot raise capabilities on capability-free launchers
    // Still require an exact 16-hex-digit kernel mask so signed or truncated records fail closed
    if !is_hex_capability_mask(inheritable) {
        return Err(invalid_status());
    }
    for capability in [permitted, effective, ambient] {
        if !is_hex_capability_mask(capability) {
            return Err(invalid_status());
        }
        if u64::from_str_radix(capability, 16).ok() != Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TShark sandbox requires no process capabilities",
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_hex_capability_mask(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "linux")]
fn check_ids(value: &str) -> io::Result<()> {
    let ids: Vec<u32> = value
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| invalid_status())?;
    let [real, effective, saved, filesystem] = ids.as_slice() else {
        return Err(invalid_status());
    };
    if *real == 0 || real != effective || real != saved || real != filesystem {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TShark sandbox requires matching non-root credentials",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn invalid_status() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "cannot verify process credentials",
    )
}

#[cfg(target_os = "linux")]
pub(in crate::workbench::tshark) fn trusted_system_executable(path: &Path) -> io::Result<File> {
    let executable = VerifiedExecutable::open(path)?;
    if fs::fstat(&executable.file)?.st_uid != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sandbox launcher is not owned by root",
        ));
    }
    // File capabilities could otherwise grant privileges before bwrap sets NoNewPrivs
    match fs::fgetxattr(&executable.file, "security.capability", &mut [0u8; 1]) {
        Err(rustix::io::Errno::NODATA) => Ok(executable.file),
        Ok(_) | Err(rustix::io::Errno::RANGE) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sandbox launcher has file capabilities",
        )),
        Err(error) => Err(error.into()),
    }
}

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn seccomp_filter() -> io::Result<Vec<u8>> {
    // seccomp_data begins with the syscall number, architecture, and instruction pointer
    const LOAD_WORD: u16 = 0x20;
    const JUMP_EQUAL: u16 = 0x15;
    const JUMP_GREATER_EQUAL: u16 = 0x35;
    const JUMP_BITS_SET: u16 = 0x45;
    const RETURN: u16 = 0x06;
    const KILL_PROCESS: u32 = 0x8000_0000;
    const RETURN_ERRNO: u32 = 0x0005_0000;
    const ALLOW: u32 = 0x7fff_0000;
    const CLONE_NEWTIME: libc::c_int = 0x80;
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc000_00b7;
    let mut instructions = Vec::new();
    push_instruction(&mut instructions, LOAD_WORD, 0, 0, 4);
    push_instruction(&mut instructions, JUMP_EQUAL, 1, 0, ARCH);
    push_instruction(&mut instructions, RETURN, 0, 0, KILL_PROCESS);
    push_instruction(&mut instructions, LOAD_WORD, 0, 0, 0);
    // The x32 ABI shares the x86-64 architecture code but has different syscall numbers
    #[cfg(target_arch = "x86_64")]
    {
        push_instruction(&mut instructions, JUMP_GREATER_EQUAL, 0, 1, 0x4000_0000);
        push_instruction(&mut instructions, RETURN, 0, 0, KILL_PROCESS);
    }
    #[cfg(target_arch = "aarch64")]
    let _ = JUMP_GREATER_EQUAL;
    let clone3 = u32::try_from(libc::SYS_clone3).map_err(|_| unsupported())?;
    push_instruction(&mut instructions, JUMP_EQUAL, 0, 1, clone3);
    // glibc retries ordinary clone when clone3 reports that it is unavailable
    push_instruction(
        &mut instructions,
        RETURN,
        0,
        0,
        RETURN_ERRNO | u32::try_from(libc::ENOSYS).map_err(|_| unsupported())?,
    );
    let clone = u32::try_from(libc::SYS_clone).map_err(|_| unsupported())?;
    push_instruction(&mut instructions, JUMP_EQUAL, 0, 4, clone);
    push_instruction(&mut instructions, LOAD_WORD, 0, 0, 16);
    let namespace_flags = libc::CLONE_NEWNS
        | libc::CLONE_NEWCGROUP
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | CLONE_NEWTIME;
    push_instruction(
        &mut instructions,
        JUMP_BITS_SET,
        0,
        1,
        u32::try_from(namespace_flags).map_err(|_| unsupported())?,
    );
    push_instruction(
        &mut instructions,
        RETURN,
        0,
        0,
        RETURN_ERRNO | u32::try_from(libc::EPERM).map_err(|_| unsupported())?,
    );
    push_instruction(&mut instructions, LOAD_WORD, 0, 0, 0);
    for &syscall in BLOCKED_SYSCALLS {
        push_instruction(
            &mut instructions,
            JUMP_EQUAL,
            0,
            1,
            u32::try_from(syscall).map_err(|_| unsupported())?,
        );
        push_instruction(
            &mut instructions,
            RETURN,
            0,
            0,
            RETURN_ERRNO | u32::try_from(libc::EPERM).map_err(|_| unsupported())?,
        );
    }
    push_instruction(&mut instructions, RETURN, 0, 0, ALLOW);
    Ok(instructions)
}

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn push_instruction(bytes: &mut Vec<u8>, code: u16, yes: u8, no: u8, value: u32) {
    // sock_filter stores these four fields in native byte order without padding
    bytes.extend_from_slice(&code.to_ne_bytes());
    bytes.extend_from_slice(&[yes, no]);
    bytes.extend_from_slice(&value.to_ne_bytes());
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
pub(super) fn seccomp_filter() -> io::Result<Vec<u8>> {
    Err(unsupported())
}
